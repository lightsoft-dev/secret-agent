// Notifications for the native iPhone app, through Apple's push service (APNs).
// Apple can read these, so they say what kind of thing is waiting or happened, and nothing else:
// no secret, computer, command or address. The app fetches the rest itself.

const te = new TextEncoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const TEXT = {
  request_created: "An agent is asking to use a key.",
  device_pending: "A computer wants to join your vault.",
  deposit_created: "A computer sent a new key to store.",
  lease_used: "An agent used a key without asking, as you allowed.",
};

/** The hub's APNs settings from the environment, or null when they are not set up. */
export function apnsFrom(env) {
  if (!env.APNS_KEY || !env.APNS_KEY_ID || !env.APNS_TEAM_ID) return null;
  return { key: env.APNS_KEY, keyId: env.APNS_KEY_ID, teamId: env.APNS_TEAM_ID, topic: env.APNS_TOPIC || "dev.lightsoft.secretagent",
    // Tests send to a local server instead of Apple.
    origin: env.DEV_SHOW_CODES === "1" ? env.APNS_ORIGIN : undefined };
}

/** A registration from the app: {token: hex, sandbox: bool}, or null. The token goes into a URL path. */
export function registration(value) {
  if (typeof value?.token !== "string" || !/^[0-9a-f]{64,200}$/i.test(value.token)) return null;
  return { token: value.token.toLowerCase(), sandbox: value.sandbox === true };
}

// Apple refuses a sender that makes new tokens more than once in 20 minutes, and one older than an hour.
let cached = null;
async function senderToken(apns) {
  const at = Math.floor(Date.now() / 1000);
  if (cached && cached.keyId === apns.keyId && at - cached.at < 40 * 60) return cached.token;
  const der = Uint8Array.from(atob(apns.key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "")), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const part = (o) => b64u(te.encode(JSON.stringify(o)));
  const unsigned = `${part({ alg: "ES256", kid: apns.keyId })}.${part({ iss: apns.teamId, iat: at })}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(unsigned));
  cached = { keyId: apns.keyId, at, token: `${unsigned}.${b64u(signature)}` };
  return cached.token;
}

/** Sends one notification. Returns "gone" when the app no longer has this token. */
export async function send(device, type, apns) {
  // Nothing waits for an answer: no sound, one entry that the next use replaces, and still worth showing later.
  const used = type === "lease_used";
  const origin = apns.origin || (device.sandbox ? "https://api.sandbox.push.apple.com" : "https://api.push.apple.com");
  const res = await fetch(`${origin}/3/device/${device.token}`, {
    method: "POST",
    headers: {
      authorization: `bearer ${await senderToken(apns)}`,
      "apns-topic": apns.topic,
      "apns-push-type": "alert",
      "apns-priority": "10",
      // A computer waits five minutes for an answer; later than that there is nothing to open.
      "apns-expiration": String(Math.floor(Date.now() / 1000) + (used ? 8 * 3600 : 300)),
      ...(used && { "apns-collapse-id": type }),
    },
    body: JSON.stringify({ aps: { alert: { title: "Secret Agent", body: TEXT[type] || "Something is waiting for you." }, ...(!used && { sound: "default" }) }, type }),
  });
  if (res.ok) return "sent";
  const reason = (await res.json().catch(() => null))?.reason;
  return res.status === 410 || reason === "BadDeviceToken" ? "gone" : `failed ${res.status} ${reason ?? ""}`;
}
