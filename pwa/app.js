// The phone app's screens. The protocol is in phone.js; this file draws it.

import { Phone, valueHint, liveLeases } from "./phone.js";
import * as c from "./crypto.js";

// ------------------------------------------------------------------ storage
// IndexedDB keeps the device keys as non-extractable CryptoKeys.

const db = new Promise((resolve, reject) => {
  const open = indexedDB.open("secret-agent", 1);
  open.onupgradeneeded = () => open.result.createObjectStore("kv");
  open.onsuccess = () => resolve(open.result);
  open.onerror = () => reject(open.error);
});
const tx = async (mode, fn) => new Promise(async (resolve, reject) => {
  const request = fn((await db).transaction("kv", mode).objectStore("kv"));
  request.onsuccess = () => resolve(request.result);
  request.onerror = () => reject(request.error);
});
const store = { get: (k) => tx("readonly", (s) => s.get(k)), set: (k, v) => tx("readwrite", (s) => s.put(v, k)) };

// --------------------------------------------------------------------- gate
// The device unlock (face, fingerprint or screen lock), through a passkey. Its PRF output is half of what
// opens the vault key; the other half is this device's own key.

const PRF_SALT = c.utf8("secret-agent/prf/v1");
const gate = {
  async enroll(name) {
    if (!window.PublicKeyCredential) return store.set("gate", null);
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { id: location.hostname, name: "secret-agent" },
        user: { id: c.randomBytes(16), name: `secret-agent (${name})`, displayName: `secret-agent (${name})` },
        challenge: c.randomBytes(32),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        extensions: { prf: {} },
      },
    });
    const prf = cred.getClientExtensionResults().prf;
    await store.set("gate", { credId: c.b64u(cred.rawId), prf: !!(prf && prf.enabled) });
  },
  async kek() {
    const g = await store.get("gate");
    if (!g) return null;
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: c.randomBytes(32), rpId: location.hostname, userVerification: "required",
        allowCredentials: [{ type: "public-key", id: c.unb64u(g.credId) }],
        extensions: g.prf ? { prf: { eval: { first: PRF_SALT } } } : {},
      },
    });
    const out = assertion.getClientExtensionResults().prf?.results?.first;
    return out ? new Uint8Array(out) : null;
  },
};

// ------------------------------------------------------------ notifications

/** "on", "off", "blocked", or "unsupported" (on an iPhone: until the app is on the home screen). */
async function pushState() {
  if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) return "unsupported";
  if (Notification.permission === "denied") return "blocked";
  const registration = await navigator.serviceWorker.ready;
  return (await registration.pushManager.getSubscription()) ? "on" : "off";
}

async function enablePush(phone) {
  const info = await Phone.hubInfo(phone.state.hub);
  if (!info.push_key) throw new Error("This hub does not send notifications.");
  if ((await Notification.requestPermission()) !== "granted") throw new Error("Notifications are blocked for this app in the phone's settings.");
  const registration = await navigator.serviceWorker.ready;
  const subscription = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: c.unb64u(info.push_key) });
  await phone.call("POST", "/v1/push/subscribe", { subscription: subscription.toJSON() });
}

async function disablePush(phone) {
  const registration = await navigator.serviceWorker.ready;
  await (await registration.pushManager.getSubscription())?.unsubscribe();
  await phone.call("POST", "/v1/push/unsubscribe", {});
}

// --------------------------------------------------------------------- view

const app = document.getElementById("app");
const nav = document.getElementById("nav");

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const child of children.flat(Infinity)) if (child != null && child !== false) el.append(child);
  return el;
}

const S = { push: "unsupported", phone: null, remote: null, events: [], tab: "requests", picks: {}, draft: {}, msg: "", ok: false, busy: false, gateInfo: undefined };
const errorText = (e) => (e && e.name === "NotAllowedError" ? "The device unlock was cancelled or timed out." : (e && e.message) || String(e));
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
const oneLine = (s) => String(s || "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 240);

/** Runs an action with the buttons disabled, then shows what went wrong or right. */
async function act(fn, done) {
  if (S.busy) return;
  Object.assign(S, { busy: true, msg: "", ok: false });
  render();
  try {
    await fn();
    Object.assign(S, { msg: done || "", ok: true });
  } catch (e) {
    Object.assign(S, { msg: errorText(e), ok: false });
  }
  S.busy = false;
  await refresh();
}

async function refresh() {
  if (S.phone) {
    try {
      [S.remote, S.events] = [await S.phone.remote(), await S.phone.events(0)];
    } catch (e) {
      Object.assign(S, { msg: errorText(e), ok: false });
    }
  }
  render();
}

function brand() {
  return h("div", { class: "brand" }, h("span", {}, "secret-agent"), h("span", {}, S.phone ? S.phone.state.name : ""));
}

const message = () => (S.msg ? h("p", { class: "msg" + (S.ok ? " ok" : ""), role: "status" }, S.msg) : null);

// -------------------------------------------------------------------- setup

const DEFAULT_HUB = "https://secret-agent.dev";

function setup() {
  // Served by a hub (at /app/), the app uses that hub. Otherwise it uses the project's hosted one.
  const own = location.pathname.startsWith("/app") ? location.origin : DEFAULT_HUB;
  const d = (S.draft.setup ||= { hub: own, name: "My phone", restore: false, code: "", advanced: false, email: "", emailCode: "", sent: false, info: null, infoFor: null });
  // Ask the hub once whether a new vault needs an account.
  if (d.infoFor !== d.hub && /^https?:\/\//.test(d.hub)) {
    d.infoFor = d.hub;
    Phone.hubInfo(d.hub).then((info) => { if (d.infoFor === d.hub) { d.info = info; render(); } });
  }
  const needsAccount = !d.restore && d.info?.account_required;
  const field = (label, key, attrs = {}) => [h("label", { for: key }, label), h("input", { id: key, type: "text", value: d[key], oninput: (e) => (d[key] = e.target.value), autocapitalize: "off", autocorrect: "off", spellcheck: "false", ...attrs })];
  return [
    brand(),
    h("h1", {}, d.restore ? "Restore your vault" : "Create your vault"),
    h("p", { class: "muted" }, d.restore
      ? "Enter the recovery code. This phone takes over the vault, and each computer joins again."
      : "This phone creates the vault's key and keeps it. Computers ask; you decide here."),
    field("This phone's name", "name"),
    needsAccount ? [
      field("Your email", "email", { type: "email", inputmode: "email", autocomplete: "email", placeholder: "you@example.com" }),
      d.sent
        ? [field("Code from the email", "emailCode", { inputmode: "numeric", autocomplete: "one-time-code", class: "mono", placeholder: "000000" }),
          h("p", { class: "small muted" }, "The account is only for this hub: it counts your vaults. Your keys stay on this phone.")]
        : h("p", { class: "small muted" }, "This hub keeps vaults under an account. It sends a code to check the address; there is no password."),
    ] : null,
    d.restore ? [h("label", { for: "code" }, "Recovery code"), h("textarea", { id: "code", class: "mono", autocapitalize: "characters", spellcheck: "false", placeholder: "XXXX-XXXX-XXXX-…", oninput: (e) => (d.code = e.target.value) }, d.code)] : null,
    message(),
    needsAccount && !d.sent ? h("button", { class: "primary wide", id: "send-code", disabled: S.busy, onclick: () => act(async () => {
      const sent = await Phone.sendCode(d.hub, d.email.trim());
      d.sent = true;
      if (sent.dev_code) d.emailCode = sent.dev_code;  // a development hub has no mail to send
    }, "Check your email for the code.") }, "Send code") :
    h("button", { class: "primary wide", disabled: S.busy, onclick: () => act(async () => {
      if (!/^https?:\/\//.test(d.hub)) throw new Error("The hub address starts with https://");
      if (d.restore) {
        S.phone = await Phone.restore({ hub: d.hub, name: d.name, recovery: d.code, store, gate });
      } else {
        const made = await Phone.create({ hub: d.hub, name: d.name, store, gate, account: needsAccount ? { email: d.email.trim(), code: d.emailCode.trim() } : undefined });
        S.phone = made.phone;
        S.recovery = made.recovery;
      }
      S.gateInfo = await store.get("gate");
      delete S.draft.setup;
    }) }, d.restore ? "Restore vault" : "Create vault"),
    needsAccount && d.sent ? h("button", { class: "wide", disabled: S.busy, onclick: () => { d.sent = false; d.emailCode = ""; S.msg = ""; render(); } }, "Send a new code") : null,
    h("button", { class: "wide", onclick: () => { d.restore = !d.restore; S.msg = ""; render(); } }, d.restore ? "Create a new vault instead" : "I have a recovery code"),
    // Only someone running their own hub needs this.
    d.advanced
      ? [h("h2", {}, "Self-hosted hub"), h("p", { class: "small muted" }, "Leave this as it is unless you run your own hub."), field("Hub address", "hub", { type: "url", placeholder: DEFAULT_HUB, inputmode: "url" })]
      : h("button", { class: "wide small", style: "border:0;color:var(--muted)", id: "advanced", onclick: () => { d.advanced = true; render(); } }, "Use a self-hosted hub"),
  ];
}

function recoveryScreen() {
  return [
    brand(),
    h("h1", {}, "Save your recovery code"),
    h("p", { class: "muted" }, "Write it on paper. It is the only way back if this phone is lost or its browser data is cleared, and it is not shown again."),
    h("div", { class: "card mono code", id: "recovery-code" }, S.recovery.replaceAll("-", " ")),
    h("button", { class: "primary wide", onclick: () => { S.recovery = null; render(); } }, "I wrote it down"),
  ];
}

// ----------------------------------------------------------------- requests

const what = (r) => ({ http: `HTTP request to ${r.target}`, ssh: `SSH to ${r.target}`, fill: `Fill a password on ${r.target}`, run: "Run a command" }[r.mode] || r.mode);

function requestCard(r) {
  const secret = S.remote.secrets.find((s) => s.id === r.secret_id);
  const meta = secret && JSON.parse(secret.meta);
  const max = meta ? meta.max_lease_secs : 0;
  const refusal = Phone.refusal(r, meta, S.phone.state.computers[r.computer]);
  // Once, 15 minutes, an hour, and the key's own maximum when it is none of those.
  const options = [["once", "Once", 0], ["900", "15 min", 900], ["3600", "1 h", 3600]];
  if (max !== 900 && max !== 3600) options.push(["max", max >= 3600 ? `${Math.round(max / 3600)} h` : `${Math.max(1, Math.round(max / 60))} min`, max]);
  options.sort((a, b) => a[2] - b[2]);
  const asked = r.once ? "once" : (options.find((o) => o[2] >= Math.min(r.secs, max) && o[2] <= max) || options.findLast((o) => o[2] <= max))[0];
  const pick = (S.picks[r.id] ||= asked);
  const choice = pick === "once" ? { once: true } : { secs: pick === "max" ? max : Number(pick) };
  return h("div", { class: "card", "data-request": r.id },
    h("div", { class: "name mono" }, r.secret_id),
    h("div", { class: "muted small" }, what(r)),
    r.mode === "run" ? h("div", { class: "invite mono", style: "margin-top:8px" }, oneLine(r.target)) : null,
    h("dl", { class: "kv" },
      h("dt", {}, "Computer"), h("dd", {}, S.phone.computerName(r.computer)),
      h("dt", {}, "Session"), h("dd", { class: "mono" }, oneLine(r.session)),
      h("dt", {}, "Asks for"), h("dd", {}, r.once ? "one use" : `${Math.round(r.secs / 60)} minutes`)),
    h("div", { class: "said" }, h("b", {}, "Reason written by the agent"), `“${oneLine(r.reason)}”`),
    refusal
      ? h("p", { class: "msg" }, refusal)
      : [h("div", { class: "small muted" }, "Allow access for"),
        h("div", { class: "picker", role: "group", "aria-label": "Lease length" }, options.map(([id, label, secs]) =>
          h("button", { "aria-pressed": String(pick === id), disabled: secs > max, title: secs > max ? "Longer than this key allows" : null, onclick: () => { S.picks[r.id] = id; render(); } }, label)))],
    refusal ? null : h("button", { class: "primary wide", disabled: S.busy, onclick: () => act(() => S.phone.decide(r, choice), `${r.secret_id}: approved.`) }, "Approve"),
    h("button", { class: "wide", disabled: S.busy, onclick: () => act(() => S.phone.decide(r, null), `${r.secret_id}: denied.`) }, "Deny"));
}

function depositCard(dep) {
  const d = (S.draft[dep.id] ||= { hosts: (dep.suggested?.hosts || []).join(", "), run: (dep.suggested?.modes || []).includes("run"), header: dep.suggested?.header || "Authorization: Bearer {}", maxSecs: "3600", hint: null });
  if (d.hint === null) {
    d.hint = "…";
    S.phone.openDeposit(dep).then((v) => { d.hint = valueHint(v); v.fill(0); }, (e) => { d.hint = errorText(e); }).then(render);
  }
  const hosts = () => d.hosts.split(",").map((s) => s.trim()).filter(Boolean);
  const policy = () => ({ hosts: hosts(), modes: [...(hosts().length ? ["http"] : []), ...(d.run || !hosts().length ? ["run"] : [])], header: d.header, maxSecs: Number(d.maxSecs) });
  return h("div", { class: "card", "data-deposit": dep.id },
    h("div", { class: "muted small" }, "New key from a computer"),
    h("div", { class: "name mono" }, dep.name),
    h("dl", { class: "kv" },
      h("dt", {}, "Sent from"), h("dd", {}, S.phone.computerName(dep.computer)),
      h("dt", {}, "Value"), h("dd", { class: "mono" }, d.hint)),
    h("p", { class: "small muted" }, "Compare the ending with the key you created. Tighten the policy before storing."),
    policyFields(d),
    h("button", { class: "primary wide", disabled: S.busy, onclick: () => act(async () => { await S.phone.storeDeposit(dep, policy()); delete S.draft[dep.id]; }, `${dep.name} stored.`) }, "Store"),
    h("button", { class: "wide", disabled: S.busy, onclick: () => act(() => S.phone.rejectDeposit(dep), "Discarded.") }, "Discard"));
}

function policyFields(d) {
  const input = (label, key, attrs = {}) => [h("label", {}, label), h("input", { type: "text", value: d[key], oninput: (e) => (d[key] = e.target.value), autocapitalize: "off", autocorrect: "off", spellcheck: "false", ...attrs })];
  return [
    input("Hosts it may be sent to (comma separated)", "hosts", { placeholder: "api.example.com" }),
    input("Header it goes in", "header", { class: "mono" }),
    h("label", {}, "Longest lease"),
    h("select", { onchange: (e) => (d.maxSecs = e.target.value) }, [["900", "15 minutes"], ["3600", "1 hour"], ["28800", "8 hours"]].map(([v, t]) => h("option", { value: v, selected: d.maxSecs === v }, t))),
    h("div", { class: "checks" }, h("label", {}, h("input", { type: "checkbox", checked: d.run, onchange: (e) => (d.run = e.target.checked) }), "Also allow handing the value to a command")),
  ];
}

function deviceRequest(dev) {
  const fp = (S.draft["fp" + dev.id] ||= { text: "…" });
  if (fp.text === "…") c.fingerprint(dev.sign_pub, dev.enc_pub).then((t) => { fp.text = t; render(); });
  return h("div", { class: "card", "data-device": dev.id },
    h("div", { class: "muted small" }, "A computer wants to join"),
    h("div", { class: "name" }, dev.name),
    h("p", { class: "small muted", style: "margin-top:8px" }, "Approve only if the computer shows this same fingerprint."),
    h("div", { class: "mono code" }, fp.text),
    h("button", { class: "primary wide", disabled: S.busy, onclick: () => act(() => S.phone.approveDevice(dev), `${dev.name} can now ask for secrets.`) }, "Allow this computer"),
    h("button", { class: "wide", disabled: S.busy, onclick: () => act(() => S.phone.removeDevice(dev.id), "Refused.") }, "Refuse"));
}

const waiting = () => ({
  devices: S.remote.devices.filter((d) => d.status === "pending"),
  deposits: S.remote.deposits,
  requests: S.remote.requests,
});

function requestsTab() {
  const w = waiting();
  const any = w.devices.length + w.deposits.length + w.requests.length;
  return [
    h("h1", {}, any ? "Approve access?" : "Nothing is waiting"),
    message(),
    S.gateInfo?.prf ? null : h("p", { class: "small tag warn", style: "display:block;padding:8px 10px" },
      S.gateInfo ? "This device's passkey does not support PRF, so the device unlock is asked but the vault key is held by this device alone." : "This device has no unlock step for the vault: its key is held by this browser alone."),
    w.requests.map(requestCard), w.devices.map(deviceRequest), w.deposits.map(depositCard),
    S.push === "off" ? h("div", { class: "card", id: "push-offer" },
      h("div", { class: "name", style: "font-size:15px" }, "Hear about requests right away"),
      h("p", { class: "small muted", style: "margin:4px 0 0" }, "Without notifications you only see a request while this app is open."),
      h("button", { class: "wide", disabled: S.busy, onclick: () => act(async () => { await enablePush(S.phone); S.push = await pushState(); }, "Notifications are on.") }, "Turn on notifications")) : null,
    S.push === "blocked" ? h("p", { class: "small muted" }, "Notifications are blocked for this app in the phone's settings.") : null,
    S.push === "unsupported" && /iPhone|iPad/.test(navigator.userAgent) && !navigator.standalone
      ? h("p", { class: "small muted" }, "For notifications on an iPhone, add this app to the Home Screen (Share, then Add to Home Screen) and open it from there.") : null,
    any ? null : h("div", { class: "empty" }, "Requests from your computers appear here."),
  ];
}

// ------------------------------------------------------------------- leases

function ring(lease) {
  const total = Math.max(1, lease.expires_at - (lease.issued_at || lease.expires_at - 900)), R = 25, C = 2 * Math.PI * R;
  return h("div", { class: "ring", "data-expires": lease.expires_at, "data-total": total },
    svg(`<svg viewBox="0 0 58 58" width="58" height="58"><circle cx="29" cy="29" r="${R}" fill="none" style="stroke:var(--line)" stroke-width="3"/><circle class="arc" cx="29" cy="29" r="${R}" fill="none" style="stroke:var(--green)" stroke-width="3" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="0"/></svg>`),
    h("span", { class: "mono" }, ""));
}
const svg = (markup) => new DOMParser().parseFromString(markup, "image/svg+xml").documentElement;

function tick() {
  const now = Date.now() / 1000;
  let expired = false;
  for (const el of document.querySelectorAll(".ring")) {
    const left = Number(el.dataset.expires) - now, C = 2 * Math.PI * 25;
    el.querySelector("span").textContent = left > 0 ? mmss(left) : "0:00";
    el.querySelector(".arc").setAttribute("stroke-dashoffset", String(C * (1 - Math.max(0, Math.min(1, left / Number(el.dataset.total))))));
    if (left <= 0) expired = true;
  }
  if (expired) render();
}

function leasesTab() {
  const issued = Object.fromEntries(S.events.filter((e) => e.type === "request_approved").map((e) => [e.lease_id, e]));
  const leases = liveLeases(S.events).map((l) => ({ ...l, ...{ issued_at: issued[l.lease_id]?.at, mode: issued[l.lease_id]?.mode, target: issued[l.lease_id]?.target, session: issued[l.lease_id]?.session } }));
  return [
    h("div", { style: "display:flex;justify-content:space-between;align-items:center" }, h("h1", {}, "Active leases"),
      leases.length ? h("button", { class: "small danger", disabled: S.busy, onclick: () => act(() => S.phone.revoke({ all: true }), "Every lease is revoked.") }, "Revoke all") : null),
    message(),
    leases.length ? h("div", { class: "card" }, leases.map((l) => h("div", { class: "row", "data-lease": l.lease_id },
      ring(l),
      h("div", { class: "main" },
        h("div", { class: "name mono" }, l.secret_id),
        h("div", { class: "small muted" }, `${S.phone.computerName(l.computer)} · ${oneLine(l.session)}`),
        h("div", { class: "small muted" }, `${l.uses} use${l.uses === 1 ? "" : "s"}${l.max_uses ? ` of ${l.max_uses}` : ""}${l.last ? ` · ${oneLine(l.last).slice(0, 60)}` : ""}`)),
      h("button", { class: "small", disabled: S.busy, onclick: () => act(() => S.phone.revoke({ lease_id: l.lease_id }), "Revoked.") }, "Revoke"))))
      : h("div", { class: "empty" }, "No computer holds a secret right now."),
  ];
}

// --------------------------------------------------------------------- keys

function keysTab() {
  const d = (S.draft.add ||= { open: false, name: "", value: "", hosts: "", run: false, header: "Authorization: Bearer {}", maxSecs: "3600" });
  const hosts = () => d.hosts.split(",").map((s) => s.trim()).filter(Boolean);
  return [
    h("h1", {}, "Keys"),
    message(),
    S.remote.secrets.length ? h("div", { class: "card" }, S.remote.secrets.map((s) => {
      const meta = JSON.parse(s.meta);
      return h("div", { class: "row" },
        h("div", { class: "main" },
          h("div", { class: "name mono" }, s.id),
          h("div", { class: "small muted" }, [meta.modes.join(" + "), meta.hosts.join(", "), `up to ${meta.max_lease_secs >= 3600 ? meta.max_lease_secs / 3600 + " h" : meta.max_lease_secs / 60 + " min"}`].filter(Boolean).join(" · "))),
        h("button", { class: "small danger", disabled: S.busy, onclick: () => confirm(`Delete ${s.id}?`) && act(() => S.phone.deleteSecret(s.id), `${s.id} deleted.`) }, "Delete"));
    })) : h("div", { class: "empty" }, "No keys yet. Add one here, or run “secret-agent add NAME” on a computer."),
    d.open ? h("div", { class: "card" },
      h("label", {}, "Name"), h("input", { type: "text", class: "mono", value: d.name, placeholder: "stripe.prod", oninput: (e) => (d.name = e.target.value), autocapitalize: "off", autocorrect: "off", spellcheck: "false" }),
      h("label", {}, "Value"), h("input", { type: "password", value: d.value, oninput: (e) => (d.value = e.target.value), autocomplete: "off" }),
      policyFields(d),
      h("button", { class: "primary wide", disabled: S.busy, onclick: () => act(async () => {
        if (!d.value) throw new Error("The value is empty.");
        await S.phone.addSecret(d.name.trim(), { hosts: hosts(), modes: [...(hosts().length ? ["http"] : []), ...(d.run || !hosts().length ? ["run"] : [])], header: d.header, maxSecs: Number(d.maxSecs) }, c.utf8(d.value));
        delete S.draft.add;
      }, "Stored.") }, "Store"),
      h("button", { class: "wide", onclick: () => { delete S.draft.add; render(); } }, "Cancel"))
      : h("button", { class: "wide", onclick: () => { d.open = true; render(); } }, "Add a key on this phone"),
  ];
}

// ------------------------------------------------------------------ devices

function devicesTab() {
  const invite = (S.draft.invite ||= { text: null });
  return [
    h("h1", {}, "Devices"),
    message(),
    h("div", { class: "card" }, S.remote.devices.map((dev) => h("div", { class: "row" },
      h("div", { class: "main" },
        h("div", { class: "name" }, dev.name),
        h("div", { class: "small muted" }, dev.kind === "phone" ? "This phone · holds the key" : dev.status === "pending" ? "Waiting for your approval" : "Computer"),
        S.phone.keyChanged(dev) ? h("div", { class: "tag warn" }, "Its key is not the one you approved") : null),
      dev.kind === "phone" ? null : h("button", { class: "small danger", disabled: S.busy, onclick: () => confirm(`Remove ${dev.name}? Its leases end now.`) && act(() => S.phone.removeDevice(dev.id), `${dev.name} removed.`) }, "Remove")))),
    S.push === "on" ? h("button", { class: "wide", disabled: S.busy, onclick: () => act(async () => { await disablePush(S.phone); S.push = await pushState(); }, "Notifications are off.") }, "Turn off notifications") : null,
    h("h2", {}, "Add a computer"),
    invite.text
      ? h("div", { class: "card" },
        h("p", { class: "small muted" }, "Run this on the computer. It will show a fingerprint; approve it here once the two match."),
        h("div", { class: "invite mono", id: "invite" }, `secret-agent join ${invite.text}`),
        h("button", { class: "wide", onclick: () => navigator.clipboard?.writeText(`secret-agent join ${invite.text}`).then(() => { S.msg = "Copied."; S.ok = true; render(); }) }, "Copy"))
      : h("button", { class: "wide", onclick: async () => { invite.text = await S.phone.invite(); render(); } }, "Show the invite"),
  ];
}

// ----------------------------------------------------------------- activity

function activityTab() {
  const line = (e) => ({
    request_created: `Request · ${e.secret_id} · ${e.mode} ${oneLine(e.target).slice(0, 40)}`,
    request_approved: `Approved · ${e.secret_id}`,
    request_denied: `Denied · ${e.secret_id}`,
    request_cancelled: `Timed out · ${e.secret_id}`,
    lease_used: `Used · ${e.secret_id} · ${oneLine(e.detail).slice(0, 60)}`,
    lease_ended: `Ended · ${e.secret_id} · ${oneLine(e.detail)}`,
    lease_revoked: `Revoked · ${e.all ? "every lease" : e.secret_id || "a lease"}`,
    secret_saved: `Key stored · ${e.secret_id}`,
    secret_deleted: `Key deleted · ${e.secret_id}`,
    deposit_created: `Key sent from a computer · ${e.name}`,
    device_pending: `${e.name} asked to join`,
    device_approved: `${e.name} approved`,
    device_removed: `${e.name} removed`,
    vault_created: "Vault created",
    vault_recovered: "Vault restored on a new phone",
  }[e.type] || e.type);
  const recent = S.events.slice(-80).reverse();
  return [h("h1", {}, "Activity"), recent.length ? h("div", { class: "card" }, recent.map((e) => h("div", { class: "event" }, h("time", {}, clock(e.at)), h("div", {}, line(e))))) : h("div", { class: "empty" }, "Nothing yet.")];
}

// --------------------------------------------------------------------- shell

const TABS = [["requests", "Requests", requestsTab], ["leases", "Leases", leasesTab], ["keys", "Keys", keysTab], ["devices", "Devices", devicesTab], ["activity", "Activity", activityTab]];

function render() {
  const signedIn = S.phone && S.remote && !S.recovery;
  nav.hidden = !signedIn;
  if (!S.phone) return app.replaceChildren(...setup().flat(Infinity).filter(Boolean));
  if (S.recovery) return app.replaceChildren(...recoveryScreen());
  if (!S.remote) return app.replaceChildren(brand(), message() || h("div", { class: "empty" }, "Connecting to the hub…"));
  const w = waiting(), count = w.devices.length + w.deposits.length + w.requests.length;
  const focused = document.activeElement?.closest?.("#app") && ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName);
  // Leave a form the user is typing in alone; it is redrawn on the next action.
  if (!focused) app.replaceChildren(brand(), ...TABS.find((t) => t[0] === S.tab)[2]().flat(Infinity).filter(Boolean));
  nav.replaceChildren(h("div", {}, TABS.map(([id, label]) => h("button", { "aria-current": S.tab === id ? "page" : null, onclick: () => { S.tab = id; S.msg = ""; document.activeElement?.blur?.(); render(); } },
    label, id === "requests" && count ? h("span", { class: "count" }, String(count)) : null))));
  tick();
}

async function follow() {
  let after = S.events.at(-1)?.seq || 0;
  for (;;) {
    try {
      const events = await S.phone.events(after, 25);
      if (events.length) {
        after = events.at(-1).seq;
        if (!S.busy) await refresh();
      }
    } catch {
      await new Promise((r) => setTimeout(r, 4000));
    }
  }
}

async function start() {
  S.phone = await Phone.load(store, gate);
  S.gateInfo = await store.get("gate");
  render();
  if (!S.phone) {
    // Wait for setup to finish.
    await new Promise((resolve) => { const t = setInterval(() => S.phone && (clearInterval(t), resolve()), 200); });
  }
  S.push = await pushState().catch(() => "unsupported");
  await refresh();
  setInterval(tick, 1000);
  document.addEventListener("visibilitychange", () => !document.hidden && refresh());
  follow();
}

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
navigator.storage?.persist?.();
start();
