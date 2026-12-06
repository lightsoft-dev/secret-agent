// Web Push from the hub: RFC 8291 message encryption and RFC 8292 (VAPID).
// The push service in the middle (Apple, Google, Mozilla) sees only ciphertext.

const te = new TextEncoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function unb64u(s) {
  const bin = atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (String(s).length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
async function hkdf(salt, ikm, info, length) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8));
}

/** Only real push services: a subscription's endpoint is a URL the hub will call. */
export function allowedEndpoint(endpoint, dev = false) {
  let url;
  try { url = new URL(endpoint); } catch { return false; }
  if (dev && url.protocol === "http:" && url.hostname === "127.0.0.1") return true;
  if (url.protocol !== "https:") return false;
  const h = url.hostname;
  return h === "fcm.googleapis.com" || h === "updates.push.services.mozilla.com" || h.endsWith(".push.apple.com") || h.endsWith(".notify.windows.com") || h.endsWith(".push.services.mozilla.com");
}

/** Encrypts `plaintext` for a subscription ({keys: {p256dh, auth}}): the aes128gcm body. */
export async function encrypt(subscription, plaintext) {
  const uaPublic = unb64u(subscription.keys.p256dh), auth = unb64u(subscription.keys.auth);
  const as = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const ua = await crypto.subtle.importKey("raw", uaPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: ua }, as.privateKey, 256));
  const ikm = await hkdf(auth, shared, concat(te.encode("WebPush: info\0"), uaPublic, asPublic), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  // One record; 0x02 marks it as the last.
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, concat(plaintext, Uint8Array.of(2))));
  return concat(salt, Uint8Array.of(0, 0, 16, 0), Uint8Array.of(asPublic.length), asPublic, ct);
}

/** The Authorization header that tells a push service which server is sending. */
export async function vapidHeader(endpoint, vapid) {
  const key = await crypto.subtle.importKey("jwk", vapid.privateJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const part = (o) => b64u(te.encode(JSON.stringify(o)));
  const unsigned = `${part({ typ: "JWT", alg: "ES256" })}.${part({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: vapid.subject })}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(unsigned));
  return `vapid t=${unsigned}.${b64u(signature)}, k=${vapid.publicKey}`;
}

/** Sends one notification. Returns "gone" when the subscription no longer exists. */
export async function send(subscription, message, vapid) {
  const res = await fetch(subscription.endpoint, {
    method: "POST",
    headers: {
      authorization: await vapidHeader(subscription.endpoint, vapid),
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      ttl: "120",
      urgency: "high",
    },
    body: await encrypt(subscription, te.encode(JSON.stringify(message))),
  });
  if (res.status === 404 || res.status === 410) return "gone";
  return res.ok ? "sent" : `failed ${res.status}`;
}

/** The server's VAPID settings from the environment, or null when push is not set up. */
export function vapidFrom(env) {
  if (!env.VAPID_PRIVATE_JWK || !env.VAPID_PUBLIC) return null;
  try {
    return { privateJwk: JSON.parse(env.VAPID_PRIVATE_JWK), publicKey: env.VAPID_PUBLIC, subject: env.VAPID_SUBJECT || "https://secret-agent.dev" };
  } catch {
    return null;
  }
}
