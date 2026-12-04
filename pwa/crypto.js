// Crypto for the phone app, on WebCrypto only. The formats are those of
// spec/PROTOCOL.md and core/ (Rust); test/interop.mjs checks the two agree.
//
// Private keys are created non-extractable: this code can use them, and
// nothing can read them out.

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const utf8 = (s) => te.encode(s);
export const text = (b) => td.decode(b);

export function b64u(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(s) {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
export const randomId = () => [...randomBytes(12)].map((b) => b.toString(16).padStart(2, "0")).join("");
export const sha256 = async (bytes) => new Uint8Array(await subtle.digest("SHA-256", bytes));

// Canonical JSON: keys sorted, no whitespace. Signed and bound values use these bytes.
export function canonicalJson(v) {
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  if (v && typeof v === "object") {
    return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}

// ------------------------------------------------------------------ HKDF

async function hmac(key, data) {
  const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data));
}

const hkdfExtract = (salt, ikm) => hmac(salt.length ? salt : new Uint8Array(32), ikm);

async function hkdfExpand(prk, info, length) {
  let out = new Uint8Array(0), block = new Uint8Array(0);
  for (let i = 1; out.length < length; i++) {
    block = await hmac(prk, concat(block, info, Uint8Array.of(i)));
    out = concat(out, block);
  }
  return out.slice(0, length);
}

/** HKDF-SHA256 with an empty salt. */
export async function hkdf(ikm, info, length = 32) {
  return hkdfExpand(await hkdfExtract(new Uint8Array(0), ikm), utf8(info), length);
}

// ------------------------------------------------------------------ keys

const ECDH = { name: "ECDH", namedCurve: "P-256" };
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };

/** A key others seal to. `extractable` is for tests only. */
export const newEncKey = (extractable = false) => subtle.generateKey(ECDH, extractable, ["deriveBits"]);
export const newSignKey = (extractable = false) => subtle.generateKey(ECDSA, extractable, ["sign", "verify"]);
export const publicOf = async (pair) => b64u(await subtle.exportKey("raw", pair.publicKey));

export async function sign(pair, message) {
  return b64u(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, message)); // r||s
}

export async function verify(publicB64u, message, signature) {
  const key = await subtle.importKey("raw", unb64u(publicB64u), ECDSA, false, ["verify"]);
  return subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64u(signature), message);
}

export async function fingerprint(signPub, encPub) {
  const d = await sha256(utf8(`${signPub}.${encPub}`));
  const hex = [...d.slice(0, 8)].map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join("");
  return hex.match(/.{4}/g).join(" ");
}

// ------------------------------------------------------------------ HPKE
// RFC 9180 base mode: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.

const i2osp = (n, len) => Uint8Array.from({ length: len }, (_, i) => (n >> (8 * (len - 1 - i))) & 255);
const KEM_SUITE = concat(utf8("KEM"), i2osp(0x0010, 2));
const HPKE_SUITE = concat(utf8("HPKE"), i2osp(0x0010, 2), i2osp(0x0001, 2), i2osp(0x0002, 2));
const V1 = utf8("HPKE-v1");

const labeledExtract = (salt, suite, label, ikm) => hkdfExtract(salt, concat(V1, suite, utf8(label), ikm));
const labeledExpand = (prk, suite, label, info, len) => hkdfExpand(prk, concat(i2osp(len, 2), V1, suite, utf8(label), info), len);

async function dh(privateKey, publicRaw) {
  const pub = await subtle.importKey("raw", publicRaw, ECDH, false, []);
  return new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, privateKey, 256));
}

async function keySchedule(shared, info) {
  const empty = new Uint8Array(0);
  const context = concat(
    Uint8Array.of(0),
    await labeledExtract(empty, HPKE_SUITE, "psk_id_hash", empty),
    await labeledExtract(empty, HPKE_SUITE, "info_hash", info),
  );
  const secret = await labeledExtract(shared, HPKE_SUITE, "secret", empty);
  const key = await labeledExpand(secret, HPKE_SUITE, "key", context, 32);
  const nonce = await labeledExpand(secret, HPKE_SUITE, "base_nonce", context, 12);
  return { key: await subtle.importKey("raw", key, "AES-GCM", false, ["encrypt", "decrypt"]), nonce };
}

async function sharedSecret(dhOut, enc, recipientRaw) {
  const prk = await labeledExtract(new Uint8Array(0), KEM_SUITE, "eae_prk", dhOut);
  return labeledExpand(prk, KEM_SUITE, "shared_secret", concat(enc, recipientRaw), 32);
}

/** Seals to a public key (base64url raw point). Returns {enc, ct}. */
export async function hpkeSeal(recipientB64u, info, plaintext) {
  const recipient = unb64u(recipientB64u);
  const eph = await subtle.generateKey(ECDH, false, ["deriveBits"]);
  const enc = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const { key, nonce } = await keySchedule(await sharedSecret(await dh(eph.privateKey, recipient), enc, recipient), utf8(info));
  const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: new Uint8Array(0) }, key, plaintext);
  return { enc: b64u(enc), ct: b64u(ct) };
}

/** Opens what was sealed to `pair`'s public key. Throws if it does not open. */
export async function hpkeOpen(pair, info, sealed) {
  const enc = unb64u(sealed.enc);
  const recipient = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  const { key, nonce } = await keySchedule(await sharedSecret(await dh(pair.privateKey, enc), enc, recipient), utf8(info));
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: new Uint8Array(0) }, key, unb64u(sealed.ct)));
}

// ------------------------------------------------------------------ AEAD

/** AES-256-GCM under a 32-byte key. Returns {nonce, ct}. */
export async function aeadSeal(keyBytes, aad, plaintext) {
  const key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const nonce = randomBytes(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: utf8(aad) }, key, plaintext);
  return { nonce: b64u(nonce), ct: b64u(ct) };
}

export async function aeadOpen(keyBytes, aad, boxed) {
  const key = await subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: unb64u(boxed.nonce), additionalData: utf8(aad) }, key, unb64u(boxed.ct)));
}

// --------------------------------------------------------- recovery code

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function recoveryText(bytes) {
  let bits = 0, acc = 0, out = "";
  for (const b of bytes) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(acc >>> (bits - 5)) & 31]; bits -= 5; }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out.match(/.{1,4}/g).join("-");
}

export function recoveryParse(textIn) {
  let bits = 0, acc = 0;
  const out = [];
  for (const ch of textIn.toUpperCase().replace(/[^A-Z0-9]/g, "")) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error("A recovery code uses only A–Z and 2–7.");
    acc = (acc << 5) | v; bits += 5;
    if (bits >= 8) { out.push((acc >>> (bits - 8)) & 255); bits -= 8; }
    acc &= (1 << bits) - 1;
  }
  if (out.length !== 32) throw new Error("A recovery code is 52 characters.");
  return Uint8Array.from(out);
}

export const recoveryKek = (code) => hkdf(code, "secret-agent/kek/recovery/v1");
export const recoveryToken = (code) => hkdf(code, "secret-agent/recovery-auth/v1");

// ------------------------------------------------------------ request auth

/** The headers that authenticate one request to a hub. */
export async function requestHeaders(signPair, deviceId, method, path, body) {
  const time = Math.floor(Date.now() / 1000);
  const message = `secret-agent/request/v1\n${method}\n${path}\n${time}\n${b64u(await sha256(utf8(body)))}`;
  return { "x-sa-device": deviceId, "x-sa-time": String(time), "x-sa-sig": await sign(signPair, utf8(message)), "content-type": "application/json" };
}
