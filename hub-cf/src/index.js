// The hub on Cloudflare: a Worker in front of one Durable Object per vault.
//
// It speaks the same protocol as the self-hosted hub (hub/src/main.rs). It
// stores ciphertext and relays requests; it never holds a key that opens a
// secret. Every request is signed by a device key the vault's phone approved.

import { DurableObject } from "cloudflare:workers";
import * as push from "./push.js";
import * as apns from "./apns.js";

const MAX_BODY = 256 * 1024;
const MAX_AGE_SECS = 120;
const LIMITS = {
  vaultsPerAddressPerHour: 100, // an office or a home shares one address
  requestsPerDevicePerMinute: 600,
  pendingJoins: 5,
  pendingRequests: 20,
  deposits: 20,
  secrets: 500,
  access: 200,
  eventsKept: 5000,
  vaultsPerAccount: 5,
  codesPerEmailPerHour: 5,
  codesPerAddressPerHour: 30,
  codeMinutes: 10,
  codeAttempts: 5,
};

const PAIR_ID = /^[A-Za-z0-9_-]{20,64}$/;
const PAIR_SECS = 600;

const now = () => Math.floor(Date.now() / 1000);
const json = (status, value) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json", ...CORS } });
const err = (status, message) => json(status, { error: message });
const CORS = {
  // Requests are authenticated by signature, not by cookie, so any origin may call.
  "access-control-allow-origin": "*",
  "access-control-allow-headers": "content-type, x-sa-device, x-sa-time, x-sa-sig",
  "access-control-max-age": "86400",
};

const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function unb64u(s) {
  const bin = atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (String(s).length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
const randomId = () => [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, "0")).join("");
const isId = (s) => typeof s === "string" && /^[0-9a-f]{24}$/.test(s);

/** Checks a request's signature: ECDSA P-256 over SHA-256, r||s. */
async function verifyRequest(signPub, method, path, time, body, signature) {
  if (!Number.isFinite(time) || Math.abs(time - now()) > MAX_AGE_SECS) return "request timestamp is too old or too new";
  try {
    const key = await crypto.subtle.importKey("raw", unb64u(signPub), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const message = new TextEncoder().encode(`secret-agent/request/v1\n${method}\n${path}\n${time}\n${b64u(await sha256(new TextEncoder().encode(body)))}`);
    return (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64u(signature), message)) ? null : "bad signature";
  } catch {
    return "bad signature";
  }
}

// ---------------------------------------------------------------------- email

const validEmail = (e) => typeof e === "string" && e.length <= 254 && /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(e);

/** Sends the sign-up code. Returns {dev_code} only in local development. */
async function sendCode(env, email, code) {
  const subject = `${code} is your secret-agent code`;
  const text = `Your secret-agent code is ${code}.\n\nEnter it in the app to create your vault. It works for ${LIMITS.codeMinutes} minutes.\nIf you did not ask for this, ignore this email.\n`;
  const from = env.EMAIL_FROM || "secret-agent <no-reply@secret-agent.dev>";
  if (env.RESEND_API_KEY) {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
      body: JSON.stringify({ from, to: [email], subject, text }),
    });
    if (!res.ok) throw new Error(`the mail service answered ${res.status}`);
    return {};
  }
  if (env.CF_EMAIL_TOKEN && env.CF_ACCOUNT_ID) {
    // Cloudflare's email sending API. The sending domain has to be set up in the dashboard first.
    const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/email/sending/send`, {
      method: "POST",
      headers: { authorization: `Bearer ${env.CF_EMAIL_TOKEN}`, "content-type": "application/json" },
      body: JSON.stringify({ from: /<([^>]+)>/.exec(from)?.[1] || from, to: email, subject, text }),
    });
    if (!res.ok) {
      const detail = await res.json().then((d) => d.errors?.[0]?.message, () => null);
      throw new Error(`the mail service answered ${res.status}${detail ? ` (${detail})` : ""}`);
    }
    return {};
  }
  if (env.EMAIL) {
    // Cloudflare's send_email binding takes a raw message.
    const { EmailMessage } = await import("cloudflare:email");
    const address = /<([^>]+)>/.exec(from)?.[1] || from;
    const raw = [`From: ${from}`, `To: <${email}>`, `Subject: ${subject}`, `Message-ID: <${crypto.randomUUID()}@secret-agent.dev>`, `Date: ${new Date().toUTCString()}`,
      "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "", text].join("\r\n");
    await env.EMAIL.send(new EmailMessage(address, email, raw));
    return {};
  }
  // Local development only: there is nowhere to send mail, so the code comes back in the answer.
  if (env.DEV_SHOW_CODES === "1") return { dev_code: code };
  throw new Error("this hub has no way to send email yet");
}

const clip = (s, n = 80) => String(s ?? "").replace(/[\u0000-\u001f]/g, " ").slice(0, n);
/** Events a phone should hear about at once, and what the notification says. */
const NOTICES = {
  // The keys of one command are asked for together, and ring once.
  request_created: (e) => !e.joins && ({ title: "Approve access?", body: `${clip(e.secret_id, 64)} · ${e.mode === "run" ? "run a command" : `${clip(e.mode, 8)} ${clip(e.target, 60)}`}` }),
  device_pending: (e) => ({ title: "A computer wants to join", body: clip(e.name) }),
  deposit_created: (e) => ({ title: "New key from a computer", body: clip(e.name) }),
  // Only for a use that nobody was just asked about: see usedUnasked.
  lease_used: (e) => e.unasked && ({ title: "Key used", body: `${clip(e.secret_id, 64)} · ${clip(e.detail)}`, tag: `used ${clip(e.secret_id, 64)}` }),
};
/** After an alert about a key's use, more uses of that key are only in the journal for this long. */
const USE_ALERT_SECS = 60;

// --------------------------------------------------------------------- worker

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    if (!url.pathname.startsWith("/v1/")) {
      // The website (site/) is at /, the phone app at /app/.
      if (url.pathname === "/app") return Response.redirect(new URL("/app/", url), 302);
      return env.ASSETS.fetch(request);
    }
    if (Number(request.headers.get("content-length") || 0) > MAX_BODY) return err(413, "the request is too large");
    const body = await request.text();
    if (body.length > MAX_BODY) return err(413, "the request is too large");
    const path = url.pathname + url.search;
    const device = request.headers.get("x-sa-device") || "";
    const address = request.headers.get("cf-connecting-ip") || "unknown";
    const directory = env.DIRECTORY.get(env.DIRECTORY.idFromName("global"));
    const accounts = env.REQUIRE_ACCOUNT === "1";

    // What a client needs to know before it has a key here.
    if (request.method === "GET" && url.pathname === "/v1/info") return json(200, { account_required: accounts, vaults_per_account: LIMITS.vaultsPerAccount, push_key: push.vapidFrom(env)?.publicKey ?? null, apns: !!apns.apnsFrom(env) });
    if (request.method === "POST" && url.pathname === "/v1/account/start") {
      let email;
      try { email = String(JSON.parse(body).email || "").trim().toLowerCase(); } catch { return err(400, "bad json"); }
      if (!validEmail(email)) return err(400, "that does not look like an email address");
      const started = await directory.startCode(email, address);
      if (started.error) return err(429, started.error);
      try {
        return json(200, { sent: true, minutes: LIMITS.codeMinutes, ...(await sendCode(env, email, started.code)) });
      } catch (e) {
        return err(502, `could not send the email: ${e.message}`);
      }
    }

    // A computer showing a pairing code has no identity here yet. It asks by
    // the hash of its code, and what it gets is sealed to its own key.
    if (request.method === "GET" && url.pathname.startsWith("/v1/pair/")) {
      const rid = url.pathname.slice("/v1/pair/".length);
      if (!PAIR_ID.test(rid)) return err(400, "bad pairing id");
      return json(200, { sealed: await directory.takePair(rid) });
    }

    // Which vault is this for? A device id starts with its vault's id.
    let vault;
    let fresh = false;
    if (device === "self") {
      let parsed;
      try { parsed = JSON.parse(body); } catch { return err(400, "bad json"); }
      if (request.method === "POST" && url.pathname === "/v1/vaults") {
        if (!(await directory.allowVault(address))) return err(429, "too many vaults were created from this address; try again later");
        vault = randomId();
        if (accounts) {
          // A vault on this hub belongs to an account: an email address its owner proved with a code.
          const email = String(parsed.email || "").trim().toLowerCase();
          if (!validEmail(email) || typeof parsed.code !== "string") return err(403, "this hub needs an email address and the code sent to it");
          const redeemed = await directory.redeem(email, parsed.code.trim(), vault);
          if (redeemed.error) return err(redeemed.status, redeemed.error);
        }
        fresh = true;
      } else if (request.method === "POST" && url.pathname === "/v1/join") {
        vault = parsed.vault_id;
      } else if (request.method === "POST" && url.pathname === "/v1/recover") {
        let token;
        try { token = unb64u(parsed.token); } catch { return err(400, "token is required"); }
        vault = await directory.lookup(b64u(await sha256(token)));
        if (!vault) return err(404, "that recovery code does not match a vault here");
      } else {
        return err(401, "this call needs an enrolled device");
      }
    } else {
      vault = device.split(".")[0];
    }
    if (!isId(vault)) return err(device === "self" ? 404 : 401, device === "self" ? "no such vault" : "unknown device");

    const stub = env.VAULT.get(env.VAULT.idFromName(vault));
    const [status, value] = await stub.handle({
      vault, fresh, method: request.method, path, body, device,
      time: Number(request.headers.get("x-sa-time")), signature: request.headers.get("x-sa-sig") || "",
    });
    return json(status, value);
  },
};

// ------------------------------------------------------------------ directory

/** Finds a vault by its recovery verifier, and limits how fast vaults are made. */
export class Directory extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS verifiers (verifier TEXT PRIMARY KEY, vault TEXT NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS created (address TEXT NOT NULL, at INTEGER NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS accounts (email TEXT PRIMARY KEY, created INTEGER NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS account_vaults (email TEXT NOT NULL, vault TEXT NOT NULL PRIMARY KEY, created INTEGER NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS codes (email TEXT PRIMARY KEY, hash TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS code_sends (who TEXT NOT NULL, at INTEGER NOT NULL)");
    ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS pairs (rid TEXT PRIMARY KEY, sealed TEXT NOT NULL, at INTEGER NOT NULL)");
  }

  /** Holds what a phone sealed for the computer whose pairing code it scanned. */
  putPair(rid, sealed) {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM pairs WHERE at < ?", now() - PAIR_SECS);
    sql.exec("INSERT OR REPLACE INTO pairs (rid, sealed, at) VALUES (?, ?, ?)", rid, JSON.stringify(sealed), now());
  }

  /** Hands it over once. */
  takePair(rid) {
    const sql = this.ctx.storage.sql;
    const row = sql.exec("SELECT sealed FROM pairs WHERE rid = ? AND at >= ?", rid, now() - PAIR_SECS).toArray()[0];
    if (!row) return null;
    sql.exec("DELETE FROM pairs WHERE rid = ?", rid);
    return JSON.parse(row.sealed);
  }

  /** Makes a sign-up code for an email address. Only its hash is kept. */
  async startCode(email, address) {
    const sql = this.ctx.storage.sql, t = now();
    sql.exec("DELETE FROM code_sends WHERE at < ?", t - 3600);
    const sent = (who) => sql.exec("SELECT COUNT(*) AS n FROM code_sends WHERE who = ?", who).one().n;
    if (sent(`e:${email}`) >= LIMITS.codesPerEmailPerHour) return { error: "too many codes were sent to this address; try again in an hour" };
    if (sent(`a:${address}`) >= LIMITS.codesPerAddressPerHour) return { error: "too many codes were asked for from this network; try again later" };
    sql.exec("INSERT INTO code_sends (who, at) VALUES (?, ?), (?, ?)", `e:${email}`, t, `a:${address}`, t);
    // Six digits, drawn without modulo bias.
    let n;
    do { n = crypto.getRandomValues(new Uint32Array(1))[0]; } while (n >= 4294000000);
    const code = String(n % 1000000).padStart(6, "0");
    sql.exec("INSERT OR REPLACE INTO codes (email, hash, expires, attempts) VALUES (?, ?, ?, 0)", email, await this.codeHash(email, code), t + LIMITS.codeMinutes * 60);
    return { code };
  }

  async codeHash(email, code) { return b64u(await sha256(new TextEncoder().encode(`secret-agent/code/v1\n${email}\n${code}`))); }

  /** Spends a code to put a new vault under the email's account. */
  async redeem(email, code, vault) {
    const sql = this.ctx.storage.sql, t = now();
    const row = sql.exec("SELECT hash, expires, attempts FROM codes WHERE email = ?", email).toArray()[0];
    if (!row || row.expires < t) return { status: 403, error: "that code has expired; ask for a new one" };
    if (row.attempts >= LIMITS.codeAttempts) return { status: 403, error: "too many wrong tries; ask for a new code" };
    if (row.hash !== (await this.codeHash(email, code))) {
      sql.exec("UPDATE codes SET attempts = attempts + 1 WHERE email = ?", email);
      return { status: 403, error: "that code is not right" };
    }
    if (sql.exec("SELECT COUNT(*) AS n FROM account_vaults WHERE email = ?", email).one().n >= LIMITS.vaultsPerAccount) {
      return { status: 429, error: `this account already has ${LIMITS.vaultsPerAccount} vaults, the most one account can have` };
    }
    sql.exec("DELETE FROM codes WHERE email = ?", email);
    sql.exec("INSERT OR IGNORE INTO accounts (email, created) VALUES (?, ?)", email, t);
    sql.exec("INSERT INTO account_vaults (email, vault, created) VALUES (?, ?, ?)", email, vault, t);
    return {};
  }
  register(verifier, vault) {
    this.ctx.storage.sql.exec("INSERT OR IGNORE INTO verifiers (verifier, vault) VALUES (?, ?)", verifier, vault);
  }
  lookup(verifier) {
    return this.ctx.storage.sql.exec("SELECT vault FROM verifiers WHERE verifier = ?", verifier).toArray()[0]?.vault ?? null;
  }
  /** Forgets a deleted vault: its recovery verifier, and its place in an account.
   *  An account is only its email address and its vaults: it goes with its last vault. */
  forgetVault(vault) {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM verifiers WHERE vault = ?", vault);
    const email = sql.exec("SELECT email FROM account_vaults WHERE vault = ?", vault).toArray()[0]?.email;
    sql.exec("DELETE FROM account_vaults WHERE vault = ?", vault);
    if (email && !sql.exec("SELECT COUNT(*) AS n FROM account_vaults WHERE email = ?", email).one().n) {
      sql.exec("DELETE FROM accounts WHERE email = ?", email);
      sql.exec("DELETE FROM codes WHERE email = ?", email);
    }
  }
  allowVault(address) {
    const sql = this.ctx.storage.sql, t = now();
    sql.exec("DELETE FROM created WHERE at < ?", t - 3600);
    if (sql.exec("SELECT COUNT(*) AS n FROM created WHERE address = ?", address).one().n >= LIMITS.vaultsPerAddressPerHour) return false;
    sql.exec("INSERT INTO created (address, at) VALUES (?, ?)", address, t);
    return true;
  }
}

// ---------------------------------------------------------------------- vault

export class Vault extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.schema();
    this.waiters = new Set();
    this.rate = new Map();
  }

  schema() {
    this.sql.exec("CREATE TABLE IF NOT EXISTS docs (kind TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY (kind, id))");
    this.sql.exec("CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL)");
  }

  /** Erases the vault: every key, device, request, push subscription and event. */
  async deleteVault() {
    // Computers following the events hear this before the log is gone; the rest find
    // themselves unknown to the hub, and a daemon ends every lease when that happens.
    this.emit("lease_revoked", "hub", { all: true });
    await this.env.DIRECTORY.get(this.env.DIRECTORY.idFromName("global")).forgetVault(this.vault);
    await this.ctx.storage.deleteAll();
    // An empty schema, as for any vault id the hub has never seen: later calls get "unknown device".
    this.schema();
    for (const wake of this.waiters) wake();
    this.waiters.clear();
  }

  // -------------------------------------------------------------- storage
  get(kind, id) {
    const row = this.sql.exec("SELECT body FROM docs WHERE kind = ? AND id = ?", kind, id).toArray()[0];
    return row ? JSON.parse(row.body) : null;
  }
  put(kind, id, body) { this.sql.exec("INSERT OR REPLACE INTO docs (kind, id, body) VALUES (?, ?, ?)", kind, id, JSON.stringify(body)); }
  del(kind, id) { this.sql.exec("DELETE FROM docs WHERE kind = ? AND id = ?", kind, id); }
  list(kind) { return this.sql.exec("SELECT body FROM docs WHERE kind = ? ORDER BY rowid", kind).toArray().map((r) => JSON.parse(r.body)); }
  count(kind) { return this.sql.exec("SELECT COUNT(*) AS n FROM docs WHERE kind = ?", kind).one().n; }

  /** Records an event (the audit log) and wakes long polls. */
  emit(type, by, data = {}) {
    this.sql.exec("INSERT INTO events (body) VALUES (?)", JSON.stringify({ ...data, type, at: now(), by }));
    this.sql.exec("DELETE FROM events WHERE seq <= (SELECT MAX(seq) FROM events) - ?", LIMITS.eventsKept);
    for (const wake of this.waiters) wake();
    this.waiters.clear();
    const text = NOTICES[type]?.(data);
    if (text) this.ctx.waitUntil(this.notify({ type, ...text }));
  }

  /** Whether the phone should hear about this use: it was not asked, because the key was turned on
   *  ahead or the lease was already used once, and the key has had no alert in the last minute. */
  usedUnasked(secret, lease) {
    // The report comes from a computer. Alerts are limited to one for each stored key and minute.
    if (typeof secret !== "string" || !this.get("secret", secret)) return false;
    const quiet = this.env.DEV_SHOW_CODES === "1" && Number(this.env.USE_ALERT_SECS) || USE_ALERT_SECS;
    if (this.get("use_alert", secret)?.at > now() - quiet) return false;
    const has = (query) => this.sql.exec(`SELECT EXISTS(${query}) AS found`, String(lease)).one().found === 1;
    // The first use under a lease is the one that was just approved.
    if (has("SELECT 1 FROM docs WHERE kind = 'request' AND json_extract(body, '$.delivery.lease.lease_id') = ?")
      && !has("SELECT 1 FROM events WHERE json_extract(body, '$.type') = 'lease_used' AND json_extract(body, '$.lease_id') = ?")) return false;
    this.put("use_alert", secret, { at: now() });
    return true;
  }

  /** Tells the vault's phones that something is waiting, or that a key was used without asking. A browser's push service sees only
   *  ciphertext; Apple, for the iPhone app, sees only which of these it is. */
  async notify(message) {
    const vapid = push.vapidFrom(this.env);
    const apple = apns.apnsFrom(this.env);
    for (const sub of this.list("push")) {
      const sending = sub.apns ? apple && apns.send(sub.apns, message.type, apple) : vapid && push.send(sub.subscription, message, vapid);
      if (!sending) continue;
      const outcome = await sending.catch((e) => `failed ${e.message}`);
      if (outcome === "gone") this.del("push", sub.id);
      else if (outcome !== "sent") console.warn(`${sub.apns ? "apns" : "web push"}: ${outcome}`);
    }
  }
  eventsAfter(after) {
    return this.sql.exec("SELECT seq, body FROM events WHERE seq > ? ORDER BY seq LIMIT 500", after).toArray().map((r) => ({ ...JSON.parse(r.body), seq: r.seq }));
  }
  /** Resolves true when something changes, false at `until` (ms). */
  waitForChange(until) {
    const left = until - Date.now();
    if (left <= 0) return Promise.resolve(false);
    return new Promise((resolve) => {
      const wake = () => { clearTimeout(timer); resolve(true); };
      const timer = setTimeout(() => { this.waiters.delete(wake); resolve(false); }, left);
      this.waiters.add(wake);
    });
  }

  /** A request older than the five minutes a computer waits is over. */
  expireIfStale(request) {
    const stale = request.status === "pending" && now() > request.created + 330;
    if (stale) {
      this.put("request", request.id, { ...request, status: "cancelled" });
      this.emit("request_cancelled", "hub", { request: request.id, secret_id: request.secret_id });
    }
    return stale;
  }

  /** Forgets access opened ahead whose lease the filter names. */
  closeAccess(ends) { for (const { lease } of this.list("access")) if (ends(lease)) this.del("access", lease.lease_id); }

  allow(device) {
    const minute = Math.floor(now() / 60), entry = this.rate.get(device);
    if (!entry || entry.minute !== minute) { this.rate.set(device, { minute, n: 1 }); return true; }
    return ++entry.n <= LIMITS.requestsPerDevicePerMinute;
  }

  // --------------------------------------------------------------- routes
  async handle({ vault, fresh, method, path, body: raw, device, time, signature }) {
    this.vault = vault;
    let body = {};
    if (raw) {
      try { body = JSON.parse(raw); } catch { return [400, { error: "bad json" }]; }
      if (!body || typeof body !== "object") return [400, { error: "bad json" }];
    }
    if (!signature || !device) return [401, { error: "unsigned request" }];

    let caller;
    if (device === "self") {
      if (typeof body.sign_pub !== "string") return [400, { error: "sign_pub is missing" }];
      const bad = await verifyRequest(body.sign_pub, method, path, time, raw, signature);
      if (bad) return [401, { error: bad }];
      caller = { id: "self" };
    } else {
      const doc = this.get("device", device);
      if (!doc) return [401, { error: "unknown device" }];
      // Only the separate approval key can sign a decision for this Mac.
      const mac = method === "POST" && /^\/v1\/requests\/[0-9a-f]{24}\/mac-decision$/.test(path);
      const signer = mac ? doc.mac_approval?.grant?.sign_pub : doc.sign_pub;
      if (!signer) return [403, { error: "Mac approval is off" }];
      const bad = await verifyRequest(signer, method, path, time, raw, signature);
      if (bad) return [401, { error: bad }];
      if (!this.allow(device)) return [429, { error: "too many requests; slow down" }];
      caller = { id: device, macSigner: mac ? signer : null, phone: doc.kind === "phone", active: doc.status === "active" };
    }

    const [pathname, search = ""] = path.split("?");
    const query = new URLSearchParams(search);
    const parts = pathname.replace(/^\/+|\/+$/g, "").split("/");
    const route = `${method} ${parts.slice(0, 2).join("/")}`;
    const ok = (value = {}) => [200, value];
    const fail = (status, error) => [status, { error }];

    if (route === "POST v1/vaults" && parts.length === 2) return fresh ? this.createVault(body) : fail(409, "this vault already exists");
    if (route === "POST v1/join" && parts.length === 2) return this.join(body);
    if (route === "POST v1/recover" && parts.length === 2) return this.recover(body);
    if (caller.id === "self") return fail(401, "this call needs an enrolled device");
    if (route === "GET v1/me") return ok({ ...this.get("device", caller.id), mac_supported: true });
    if (!caller.active) return fail(403, "this device is waiting for approval on the phone");
    const phoneOnly = () => (caller.phone ? null : fail(403, "only the phone can do this"));
    const computerOnly = () => (caller.phone ? fail(403, "only a computer can do this") : null);
    const [, , a, b] = parts;

    switch (`${method} ${parts[1]}${parts.length > 2 ? "/*" : ""}${parts.length > 3 ? "/" + b : ""}`) {
      case "GET state": {
        const devices = this.list("device").map(d => ({ ...d, mac_approval: !!d.mac_approval })), secrets = this.list("secret");
        if (!caller.phone) return ok({ devices, secrets: secrets.map((s) => ({ id: s.id, meta: s.meta })) });
        return ok({
          vault: this.get("vault", this.vault), devices, secrets,
          requests: this.list("request").filter((r) => r.status === "pending" && !this.expireIfStale(r)),
          deposits: this.list("deposit"),
        });
      }
      case "GET events": {
        const after = Number(query.get("after")) || 0;
        const until = Date.now() + Math.min(Number(query.get("wait")) || 0, 25) * 1000;
        for (;;) {
          const events = this.eventsAfter(after);
          if (events.length || !(await this.waitForChange(until))) return ok({ events });
          // Removed, or its vault deleted, while it waited.
          if (!this.get("device", caller.id)) return fail(401, "unknown device");
        }
      }
      // The phone scanned a computer's pairing code: the keys came from that
      // computer's screen, so it is approved in the same step.
      case "POST devices": {
        const refused = phoneOnly(); if (refused) return refused;
        if (typeof body.sign_pub !== "string" || typeof body.enc_pub !== "string" || typeof body.name !== "string") return fail(400, "name, sign_pub and enc_pub are required");
        const device = this.newDevice("computer", "active", body);
        this.emit("device_approved", caller.id, { device, name: body.name, scanned: true });
        return ok({ device_id: device });
      }
      case "POST pair/*": {
        const refused = phoneOnly(); if (refused) return refused;
        if (!PAIR_ID.test(a) || !body.sealed || typeof body.sealed !== "object") return fail(400, "a pairing id and a sealed reply are required");
        await this.env.DIRECTORY.get(this.env.DIRECTORY.idFromName("global")).putPair(a, body.sealed);
        return ok();
      }
      case "POST devices/*/approve": {
        const refused = phoneOnly(); if (refused) return refused;
        const doc = this.get("device", a);
        if (!doc) return fail(404, "no such device");
        this.put("device", a, { ...doc, status: "active" });
        this.emit("device_approved", caller.id, { device: a, name: doc.name });
        return ok();
      }
      case "POST devices/*/mac-approval": {
        const refused = phoneOnly(); if (refused) return refused;
        const doc = this.get("device", a);
        if (doc?.kind !== "computer" || doc.status !== "active") return fail(404, "no such active computer");
        const cert = body.certificate, grant = cert?.grant;
        if (cert !== null && (grant?.computer !== a || grant.recipient !== doc.enc_pub || typeof grant.sign_pub !== "string" ||
          !grant.sealed || typeof cert.signature !== "string")) return fail(400, "invalid Mac certificate");
        if (cert && (doc.mac_approval || (body.previous ?? null) !== (doc.mac_version ?? null))) {
          return fail(409, "refresh the device roster before enabling Mac approval");
        }
        this.put("device", a, { ...doc, mac_approval: cert, mac_version: randomId() });
        this.emit("mac_approval_changed", caller.id, { device: a, enabled: !!cert });
        return ok();
      }
      case "POST devices/*/remove": {
        if (!caller.phone && a !== caller.id) return fail(403, "only the phone can remove another device");
        const doc = this.get("device", a);
        if (!doc) return fail(404, "no such device");
        if (doc.kind === "phone") return fail(409, "the vault's phone cannot be removed here");
        this.del("device", a);
        this.closeAccess((l) => l.computer_id === a);
        this.emit("device_removed", caller.id, { device: a, name: doc.name });
        return ok();
      }
      // The phone deletes its vault. The body names the vault, so a call meant for another cannot erase this one.
      case "POST vault/*": {
        const refused = phoneOnly(); if (refused) return refused;
        if (a !== "delete") return fail(404, "no such endpoint");
        if (body.vault_id !== this.vault) return fail(400, "vault_id must name this vault");
        await this.deleteVault();
        return ok();
      }
      case "POST wrap": {
        const refused = phoneOnly(); if (refused) return refused;
        const doc = this.get("vault", this.vault);
        this.put("vault", this.vault, { ...doc, umk_wraps: { [caller.id]: body.umk_wrap } });
        return ok();
      }
      case "POST push/*": {
        const refused = phoneOnly(); if (refused) return refused;
        if (a === "unsubscribe") { this.del("push", caller.id); return ok(); }
        if (a !== "subscribe") return fail(404, "no such endpoint");
        if (body.apns) {
          const device = apns.registration(body.apns);
          if (!device) return fail(400, "a device token is required");
          if (!apns.apnsFrom(this.env)) return fail(503, "this hub is not set up to send notifications to the iPhone app");
          this.put("push", caller.id, { id: caller.id, apns: device, created: now() });
          return ok();
        }
        const sub = body.subscription;
        if (!sub || typeof sub.endpoint !== "string" || typeof sub.keys?.p256dh !== "string" || typeof sub.keys?.auth !== "string") return fail(400, "a push subscription is required");
        if (!push.allowedEndpoint(sub.endpoint, this.env.DEV_SHOW_CODES === "1")) return fail(400, "that is not a push service this hub sends to");
        if (!push.vapidFrom(this.env)) return fail(503, "this hub is not set up to send notifications");
        this.put("push", caller.id, { id: caller.id, subscription: { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, created: now() });
        return ok();
      }
      case "POST secrets": {
        const refused = phoneOnly(); if (refused) return refused;
        if (typeof body.id !== "string" || typeof body.meta !== "string" || !body.box || typeof body.box !== "object") return fail(400, "id, meta and box are required");
        if (!this.get("secret", body.id) && this.count("secret") >= LIMITS.secrets) return fail(429, "this vault holds as many secrets as the hub allows");
        this.put("secret", body.id, body);
        this.emit("secret_saved", caller.id, { secret_id: body.id });
        return ok();
      }
      case "POST secrets/*/delete": {
        const refused = phoneOnly(); if (refused) return refused;
        this.del("secret", decodeURIComponent(a));
        this.del("use_alert", decodeURIComponent(a));
        this.closeAccess((l) => l.secret_id === decodeURIComponent(a));
        this.emit("secret_deleted", caller.id, { secret_id: decodeURIComponent(a) });
        return ok();
      }
      case "POST deposits": {
        const refused = computerOnly(); if (refused) return refused;
        if (this.count("deposit") >= LIMITS.deposits) return fail(429, "too many keys are waiting on the phone; decide them first");
        const id = randomId();
        this.put("deposit", id, { ...body, id, computer: caller.id, created: now() });
        this.emit("deposit_created", caller.id, { deposit: id, name: body.name });
        return ok({ id });
      }
      case "POST deposits/*/done": {
        const refused = phoneOnly(); if (refused) return refused;
        this.del("deposit", a);
        return ok();
      }
      case "POST requests": {
        const refused = computerOnly(); if (refused) return refused;
        if (typeof body.secret_id !== "string") return fail(400, "secret_id is required");
        // A computer may ask for a key it has just sent: the phone can then save it and allow the use together.
        if (!this.get("secret", body.secret_id) && !this.list("deposit").some((d) => d.name === body.secret_id && d.computer === caller.id)) return fail(404, "no such secret");
        if (this.list("request").filter((r) => r.status === "pending" && !this.expireIfStale(r)).length >= LIMITS.pendingRequests) return fail(429, "too many requests are waiting on the phone");
        const id = randomId();
        const joins = typeof body.batch === "string" && this.list("request").some((r) => r.batch === body.batch && r.computer === caller.id && r.status === "pending");
        this.put("request", id, { ...body, id, computer: caller.id, status: "pending", vault: this.vault, created: now() });
        this.emit("request_created", caller.id, { request: id, secret_id: body.secret_id, mode: body.mode, target: body.target, session: body.session, reason: body.reason, batch: body.batch, joins: joins || undefined });
        // Old decided requests are not needed once the computer has had time to fetch them.
        for (const r of this.list("request")) if (r.status !== "pending" && now() > r.created + 3600) this.del("request", r.id);
        return ok({ id });
      }
      case "GET requests/*": {
        const until = Date.now() + Math.min(Number(query.get("wait")) || 0, 25) * 1000;
        for (;;) {
          const doc = this.get("request", a);
          if (!doc) return fail(404, "no such request");
          if (doc.status !== "pending" || !(await this.waitForChange(until))) return ok(doc);
        }
      }
      case "GET requests/*/mac-key": {
        const cert = this.get("device", caller.id)?.mac_approval;
        if (!cert || caller.phone) return fail(403, "Mac approval is off");
        const req = this.get("request", a);
        if (req?.computer !== caller.id || req.status !== "pending" || this.expireIfStale(req)) return fail(404, "no pending request");
        const secret = this.get("secret", req.secret_id);
        if (!secret) return fail(404, "key removed");
        return ok({ certificate: cert, secret });
      }
      case "POST requests/*/mac-decision":
      case "POST requests/*/decide": {
        if (b === "mac-decision") {
          if (!caller.macSigner || this.get("device", caller.id)?.mac_approval?.grant?.sign_pub !== caller.macSigner) {
            return fail(403, "Mac approval signature required");
          }
        } else {
          const refused = phoneOnly(); if (refused) return refused;
        }
        const doc = this.get("request", a);
        if (!doc) return fail(404, "no such request");
        if (!caller.phone && (doc.computer !== caller.id || typeof doc.mac_nonce !== "string" || "pq" in doc)) {
          return fail(403, "this request cannot be decided here");
        }
        if (doc.status !== "pending" || this.expireIfStale(doc)) return fail(409, "this request was already decided, cancelled or timed out");
        const approved = body.approve === true;
        if (approved && (!body.delivery || typeof body.delivery !== "object")) return fail(400, "an approval carries a delivery");
        this.put("request", a, { ...doc, mac_decision: !caller.phone, status: approved ? "approved" : "denied", delivery: body.delivery ?? null, note: body.note ?? null });
        const lease = body.delivery?.lease ?? {};
        this.emit(approved ? "request_approved" : "request_denied", caller.id, {
          request: a, secret_id: doc.secret_id, computer: doc.computer, lease_id: lease.lease_id ?? null, expires_at: lease.expires_at ?? null,
          max_uses: lease.max_uses ?? null, mode: doc.mode, target: doc.target, session: doc.session,
        });
        return ok();
      }
      case "POST requests/*/cancel": {
        const doc = this.get("request", a);
        if (!doc || doc.computer !== caller.id) return fail(404, "no such request");
        if (doc.status === "pending") {
          this.put("request", a, { ...doc, status: "cancelled" });
          this.emit("request_cancelled", caller.id, { request: a, secret_id: doc.secret_id });
        }
        return ok();
      }
      // The phone opens a key to a computer before any request. The delivery is sealed and signed
      // like any other, and waits here so that the computer also finds it after a restart.
      case "POST access": {
        const refused = phoneOnly(); if (refused) return refused;
        const lease = body.delivery?.lease;
        if (!lease || lease.ahead !== true || [lease.lease_id, lease.secret_id, lease.computer_id].some((v) => typeof v !== "string" || !v)) return fail(400, "a delivery opened ahead is required");
        if (!(lease.expires_at > now())) return fail(400, "that access has already ended");
        const computer = this.get("device", lease.computer_id);
        if (computer?.kind !== "computer" || computer.status !== "active") return fail(404, "no such active computer");
        if (!this.get("secret", lease.secret_id)) return fail(404, "no such secret");
        this.closeAccess((l) => !(l.expires_at > now()));
        if (this.count("access") >= LIMITS.access) return fail(429, `this vault already has ${LIMITS.access} keys opened ahead`);
        this.put("access", lease.lease_id, body.delivery);
        this.emit("access_opened", caller.id, { secret_id: lease.secret_id, computer: lease.computer_id, lease_id: lease.lease_id, expires_at: lease.expires_at, max_uses: lease.max_uses ?? null, mode: lease.mode, hosts: lease.hosts ?? null });
        return ok();
      }
      case "GET access": {
        const refused = computerOnly(); if (refused) return refused;
        return ok({ deliveries: this.list("access").filter((d) => d.lease.computer_id === caller.id && d.lease.expires_at > now()) });
      }
      // Anyone enrolled may revoke: it only ever reduces access.
      case "POST revoke":
        // Before the event, so that a computer that hears it cannot fetch the access again.
        this.closeAccess((l) => body.all === true || (body.secret_id && body.secret_id === l.secret_id) || (typeof body.lease_id === "string" && body.lease_id && l.lease_id.startsWith(body.lease_id)));
        this.emit("lease_revoked", caller.id, { lease_id: body.lease_id ?? null, secret_id: body.secret_id ?? null, all: body.all ?? null });
        return ok();
      case "POST report": {
        const refused = computerOnly(); if (refused) return refused;
        const record = { lease_id: body.lease_id ?? null, secret_id: body.secret_id ?? null, detail: body.detail ?? null };
        if (body.what === "ended") this.emit("lease_ended", caller.id, record);
        else this.emit("lease_used", caller.id, this.usedUnasked(body.secret_id, body.lease_id) ? { ...record, unasked: true } : record);
        return ok();
      }
      default:
        return fail(404, "no such endpoint");
    }
  }

  newDevice(kind, status, body) {
    // The id starts with the vault's id: that is how the Worker finds this object.
    const id = `${this.vault}.${randomId()}`;
    this.put("device", id, { id, vault: this.vault, kind, name: body.name, sign_pub: body.sign_pub, enc_pub: body.enc_pub, status, created: now() });
    return id;
  }

  async createVault(body) {
    for (const field of ["sign_pub", "enc_pub", "name"]) if (typeof body[field] !== "string") return [400, { error: "name, sign_pub and enc_pub are required" }];
    const device = this.newDevice("phone", "active", body);
    this.put("vault", this.vault, {
      id: this.vault, owner: device, umk_wraps: { [device]: body.umk_wrap }, ck_wrap: body.ck_wrap, recovery_wrap: body.recovery_wrap,
      label: body.label ?? null, recovery_verifier: body.recovery_verifier ?? null, created: now(),
    });
    if (typeof body.recovery_verifier === "string") {
      await this.env.DIRECTORY.get(this.env.DIRECTORY.idFromName("global")).register(body.recovery_verifier, this.vault);
    }
    this.emit("vault_created", device);
    return [200, { vault_id: this.vault, device_id: device }];
  }

  join(body) {
    if (!this.get("vault", this.vault)) return [404, { error: "no such vault" }];
    if (typeof body.enc_pub !== "string" || typeof body.name !== "string") return [400, { error: "name, sign_pub and enc_pub are required" }];
    if (this.list("device").filter((d) => d.status === "pending").length >= LIMITS.pendingJoins) {
      return [429, { error: "too many computers are waiting for approval; decide them on the phone first" }];
    }
    const device = this.newDevice("computer", "pending", body);
    this.emit("device_pending", device, { device, name: body.name });
    return [200, { device_id: device }];
  }

  /** A new phone takes over with the recovery code. The Worker already matched
   *  the token to this vault; only the code itself opens the keys. Every
   *  computer is removed: each pinned the old phone. */
  async recover(body) {
    const vault = this.get("vault", this.vault);
    if (!vault) return [404, { error: "that recovery code does not match a vault here" }];
    let token;
    try { token = unb64u(body.token); } catch { return [400, { error: "token is required" }]; }
    if (b64u(await sha256(token)) !== vault.recovery_verifier) return [404, { error: "that recovery code does not match a vault here" }];
    if (typeof body.enc_pub !== "string" || typeof body.name !== "string") return [400, { error: "name, sign_pub and enc_pub are required" }];
    for (const d of this.list("device")) this.del("device", d.id);
    for (const p of this.list("push")) this.del("push", p.id);
    this.closeAccess(() => true);
    const device = this.newDevice("phone", "active", body);
    this.put("vault", this.vault, { ...vault, owner: device, umk_wraps: {} });
    this.emit("lease_revoked", device, { all: true });
    this.emit("vault_recovered", device, { name: body.name });
    return [200, { vault_id: this.vault, device_id: device, label: vault.label, ck_wrap: vault.ck_wrap, recovery_wrap: vault.recovery_wrap }];
  }
}
