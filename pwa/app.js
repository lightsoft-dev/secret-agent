// The phone app's screens. The protocol is in phone.js; this file draws it.

import { Phone, MAX_ITEM_BYTES, itemHint, itemLabel, itemMode, valueHint, liveLeases } from "./phone.js";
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

// Screen state is in memory. Recovery text, form values and invites never enter the route or history.
const app = document.getElementById("app");
const defaultHub = location.pathname.startsWith("/app") ? location.origin : "https://secret-agent.dev";
const setup = { name: "My phone", hub: defaultHub, email: "", emailCode: "", code: "", sent: false, advanced: false, restore: false };
const S = { phone: null, gateInfo: null, push: "checking", remote: null, events: [], screen: "loading",
  busy: false, message: "", error: false, syncError: "", recovery: "", review: null, add: null, invite: "", confirm: null, scan: null };
let infoHub = "", hubInfo = null;

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value == null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter(child => child != null && child !== false));
  return node;
}
const div = (cls, ...children) => el("div", { class: cls }, children);
const symbols = {
  keys: "M14 14a6 6 0 1 0-4-4l-8 8v4h5v-3h3v-3h2Zm2-8h.1",
  devices: "M3 17V5h18v12H3Zm-1 3h20",
  log: "M4 6v5h5M4 11a8.5 8.5 0 1 1 1 6M12 7v5l3 2",
  settings: "M3 7h4m6 0h8M3 17h9m6 0h3M7 7a3 3 0 1 0 6 0 3 3 0 1 0-6 0m5 10a3 3 0 1 0 6 0 3 3 0 1 0-6 0",
  warning: "M12 3 2 21h20L12 3Zm0 6v5m0 3v.1",
  verified: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5ZM8.5 11.5l2.5 2.5 5-5",
};
function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", symbols[name]);
  svg.append(path);
  return svg;
}
const p = (text, cls = "dim") => el("p", { class: cls }, text);
const title = (text, cls) => el("h1", { id: "screen-title", tabindex: "-1", class: cls }, text);
const legend = text => div("legend", text);
const sheet = (...children) => el("section", { class: "sheet" }, children);
const code = text => el("code", { class: "literal", dir: "auto" }, text);
const button = (id, label, click, cls = "", attrs = {}) => el("button", {
  id, type: "button", class: cls, disabled: S.busy, onclick: click, ...attrs
}, label);
const go = (id, label, page, cls = "menu") => button(id, cls === "menu" ? [icon(page), label] : label, () => navigate(page), cls);
const back = (page = "home", label = "Back to post") => go("back", label, page, "back");
const errorText = err => err?.name === "NotAllowedError" ? "Unlock was cancelled or timed out." : err?.message || String(err);
const time = seconds => new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
function duration(secs) {
  if (secs >= 3600 && secs % 3600 === 0) return secs / 3600 + " h";
  if (secs >= 60 && secs % 60 === 0) return secs / 60 + " min";
  return secs + " s";
}
function field(id, label, data, key, attrs = {}, tag = "input") {
  const input = el(tag, { id, disabled: S.busy, autocomplete: "off", autocapitalize: "none", spellcheck: "false",
    oninput: e => { data[key] = e.target.value; }, ...attrs });
  input.value = data[key];
  return el("label", { class: "field", for: id }, el("span", {}, label), input);
}
function checkbox(id, label, checked, change, disabled = false) {
  return el("label", { class: "check", for: id }, el("input", { id, type: "checkbox", checked, disabled: S.busy || disabled,
    onchange: e => change(e.target.checked) }), label);
}
function goTo(page) {
  stopCamera();
  S.scan = null;
  S.screen = page;
  S.review = null;
  S.add = null;
  S.invite = "";
  S.confirm = null;
}
function navigate(page) {
  goTo(page);
  S.message = "";
  render(true);
}
async function act(work, success = "") {
  if (S.busy) return;
  S.busy = true;
  S.message = "";
  render();
  try {
    await work();
    S.message = success;
    S.error = false;
  } catch (err) {
    S.message = errorText(err);
    S.error = true;
  } finally {
    if (S.phone) await refresh();
    S.busy = false;
    render();
  }
}
const mark = () => el("span", { class: "mark", "aria-hidden": "true" });
function mast() {
  return el("header", { class: "mast" }, div("wordmark",
    mark(), "secret-agent"),
    el("span", { class: "serial" }, S.phone?.state.name || "guard post"));
}
// The native LockIllustration views use the same 84-unit drawing, centered at x = 0.
let lastOpen;
function elevation(open, waiting, right) {
  function shape(tag, attrs, ...children) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
    node.append(...children);
    return node;
  }
  const lock = shape("g", { transform: `translate(${open ? -22 : waiting ? -44 : 0} 0)` },
    shape("path", { class: "shackle", d: "M-16 48V31a16 16 0 0 1 32 0v6" }),
    shape("rect", { class: "bevel", x: -32, y: 41, width: 64, height: 38, rx: 10 }),
    shape("rect", { class: "case", x: -32, y: 37, width: 64, height: 38, rx: 10 }),
    shape("circle", { cx: 0, cy: 52, r: 7 }),
    shape("path", { d: "M-3 56H3L6 67H-6Z" }));
  if (open || waiting) {
    const key = shape("g", { class: "key", transform: `translate(${open ? 0 : 44} 52)` },
      shape("path", { d: "M0 0L4-4H48V4H27V11H21V4H16V13H10V4H4Z" }),
      shape("circle", { cx: 60, cy: 0, r: 16 }),
      shape("circle", { class: "bore", cx: 60, cy: 0, r: 8 }));
    if (open && waiting) key.append(shape("circle", { class: "pending", cx: 60, cy: 0, r: 4 }));
    lock.append(key);
  }
  const drawing = shape("svg", { class: "elevation", viewBox: "-84 0 168 84", "aria-hidden": "true" }, lock);
  drawing.classList.toggle("open", open);
  drawing.classList.toggle("waiting", waiting);
  if (open && lastOpen === false) drawing.classList.add("lifting");
  lastOpen = open;
  return el("figure", {}, drawing,
    el("figcaption", { class: "plate-foot" }, el("span", {}, open ? "Access open" : "Access closed"), el("span", {}, right)));
}
function checkHub() {
  const hub = setup.hub.trim().replace(/\/+$/, "");
  if (infoHub === hub && hubInfo) return;
  infoHub = hub;
  hubInfo = null;
  if (!/^https?:\/\//i.test(hub)) return;
  Phone.hubInfo(hub).then(info => {
    if (infoHub === hub && setup.hub.trim().replace(/\/+$/, "") === hub) {
      hubInfo = info;
      if (S.screen === "setup") render();
    }
  });
}
function setupPage() {
  const account = !setup.restore && hubInfo?.account_required;
  const sendCode = async () => {
    const sent = await Phone.sendCode(setup.hub.trim(), setup.email.trim());
    setup.sent = true;
    setup.emailCode = sent.dev_code || "";
  };
  const submit = () => act(async () => {
    const hub = setup.hub.trim().replace(/\/+$/, "");
    const name = setup.name.trim();
    if (!/^https?:\/\//i.test(hub)) throw new Error("Enter a complete hub URL.");
    if (!name) throw new Error("Give this phone a name.");
    if (setup.restore) {
      S.phone = await Phone.restore({ hub, name, recovery: setup.code.trim(), store, gate });
      goTo("home");
    } else {
      if (infoHub !== hub || !hubInfo) {
        infoHub = hub;
        hubInfo = await Phone.hubInfo(hub);
      }
      if (hubInfo.account_required && !setup.sent) {
        if (!setup.email.trim()) throw new Error("Enter the email address for this vault.");
        await sendCode();
        return;
      }
      const made = await Phone.create({ hub, name, store, gate, account: hubInfo.account_required ?
        { email: setup.email.trim(), code: setup.emailCode.trim() } : undefined });
      S.phone = made.phone;
      S.recovery = made.recovery;
      goTo("recovery");
    }
    setup.code = setup.emailCode = setup.email = "";
    await connect();
  });
  const form = el("form", { class: "column", onsubmit: e => { e.preventDefault(); submit(); } },
    el("h2", {}, setup.restore ? "Recovery details" : "Phone registration"),
    field("phone-name", "Phone name", setup, "name", { required: true, autocomplete: "nickname" }),
    setup.advanced && field("hub-url", "Hub URL", setup, "hub", { type: "url", required: true, class: "mono",
      oninput: e => { setup.hub = e.target.value; setup.sent = false; setup.emailCode = ""; infoHub = ""; hubInfo = null; },
      onchange: checkHub }),
    setup.restore ? field("restore-code", "Saved recovery code", setup, "code", { required: true, class: "mono" }, "textarea") : null,
    account && field("account-email", "Account email", setup, "email", { required: true, type: "email", autocomplete: "email", readonly: setup.sent }),
    account && setup.sent && field("email-code", "Code from your inbox", setup, "emailCode", { required: true, autocomplete: "one-time-code", inputmode: "numeric" }),
    el("button", { id: "setup-submit", type: "submit", class: "primary", disabled: S.busy }, setup.restore ? "Recover on this phone" :
      account && !setup.sent ? "Email me a code" : "Create this vault"),
    account && setup.sent && button("reset-email", "Change email or request another code", () => {
      setup.sent = false; setup.emailCode = ""; render();
    }, "quiet wide"),
    button("setup-switch", setup.restore ? "Start with an empty vault" : "Use my recovery code", () => {
      setup.restore = !setup.restore; S.message = ""; render(true);
    }, "wide"),
    button("advanced", setup.advanced ? "Hide hub address" : "Configure hub address", () => {
      setup.advanced = !setup.advanced; render();
    }, "quiet wide", { "aria-expanded": String(setup.advanced) }));
  return div("layout", div("plate", legend("Vault setup"), title(setup.restore ? "Recover your post" : "Set up your post"),
    p(setup.restore ? "This phone takes control of the vault. Each computer will need to pair again." :
      "Keep keys on this phone. Decide which computers can use them, and for how long."), elevation(false, false, "Unregistered")), form);
}
function recoveryPage() {
  return sheet(legend("One-time record"), title("Keep this code"),
    p("Write down every group in order. You’ll need them if this phone is lost or its browser storage is cleared."),
    el("div", { id: "recovery-code", class: "code" }, S.recovery.replaceAll("-", " ")),
    p("Closing this screen hides the code for good.", "small"),
    button("finish-recovery", "I saved the code", () => { S.recovery = ""; navigate("home"); }, "primary"));
}
function queue() {
  const items = [];
  // A use of a key that is itself still waiting is decided together with the key.
  const together = new Set(S.remote.deposits.map(d => Phone.pendingUse(d, S.remote.requests)?.id));
  for (const [kind, rows] of [["request", S.remote.requests.filter(r => !together.has(r.id))], ["computer", S.remote.devices.filter(d => d.status === "pending")], ["deposit", S.remote.deposits]]) {
    for (const row of rows) items.push({ kind, row });
  }
  return items.sort((a, b) => a.row.created - b.row.created || a.row.id.localeCompare(b.row.id));
}
function policyDraft(suggested = {}) {
  const hosts = suggested.hosts || [];
  const modes = suggested.modes?.length ? suggested.modes : ["http"];
  const fields = suggested.fields || {};
  return { name: "", value: "", type: suggested.type || "", bytes: null,
    fields: Object.fromEntries(["host", "port", "username", "filename", "url"].map(k => [k, typeof fields[k] === "string" ? fields[k] : ""])), hosts: hosts.join(", "), modes: new Set(modes),
    header: suggested.header || "Authorization: Bearer {}", maxSecs: String(suggested.max_lease_secs || 3600) };
}
const modeLabels = { http: "Send requests to this API", ssh: "Sign in over SSH", otp: "Get a one-time password", fill: "Fill a password", run: "Pass the value to a command" };
const typeLabels = { "": "Single value", login: "Login", totp: "One-time password", file: "File", ssh: "SSH key" };
function policyFields(d) {
  const limit = field("policy-limit", "Maximum lease in seconds", d, "maxSecs", { required: true, type: "number", min: "1", step: "1", inputmode: "numeric" });
  if (d.type === "login") return [
    field("item-username", "User name", d.fields, "username", { class: "mono", placeholder: "me@example.com", autocomplete: "off" }),
    field("item-url", "Website (optional)", d.fields, "url", { class: "mono", placeholder: "https://example.com", inputmode: "url" }),
    p("The user name and password are passed to the approved command.", "small"), limit];
  if (d.type === "totp") return [
    field("item-username", "User name (optional)", d.fields, "username", { class: "mono", placeholder: "me@example.com", autocomplete: "off" }),
    p("The approved command gets one code, never the setup key.", "small"), limit];
  if (d.type === "ssh") return [
    field("item-host", "Host (optional)", d.fields, "host", { class: "mono", placeholder: "example.com" }),
    field("item-username", "User name (optional)", d.fields, "username", { class: "mono", placeholder: "git" }),
    field("item-port", "Port (optional)", d.fields, "port", { class: "mono", placeholder: "22", inputmode: "numeric" }),
    p("The computer signs in with this key for one approved command. The key never reaches the agent. The host is a note for the command and does not limit it.", "small"), limit];
  if (d.type === "file") return [field("item-filename", "File name", d.fields, "filename", { class: "mono", placeholder: "service-account.json" }),
    p("The whole file is passed to the approved command.", "small"), limit];
  return [field("policy-hosts", "Limit to these hosts (optional, comma separated)", d, "hosts", { class: "mono", placeholder: "Any host" }),
    el("fieldset", {}, el("legend", {}, "Permitted uses"), Object.entries(modeLabels).filter(([mode]) => !["ssh", "otp"].includes(mode)).map(([mode, label]) =>
      checkbox("mode-" + mode, label, d.modes.has(mode), checked => checked ? d.modes.add(mode) : d.modes.delete(mode)))),
    field("policy-header", "How the key is attached (the default fits most APIs)", d, "header", { class: "mono" }),
    limit];
}
function policy(d) {
  const maxSecs = Number(d.maxSecs);
  if (!Number.isSafeInteger(maxSecs) || maxSecs < 1) throw new Error("Enter a positive whole number of seconds.");
  if (d.type) return { type: d.type, fields: d.fields, maxSecs };
  if (!d.modes.size) throw new Error("Choose at least one permitted use.");
  return { hosts: d.hosts.split(",").map(host => host.trim()).filter(Boolean), modes: [...d.modes], header: d.header, maxSecs };
}
function beginReview(item) {
  if (!item) return;
  goTo("review");
  const review = { ...item };
  S.review = review;
  S.message = "";
  const { kind, row } = item;
  if (kind === "deposit") {
    review.policy = policyDraft(row.suggested);
    review.use = Phone.pendingUse(row, S.remote.requests)?.id;
  }
  render(true);
  if (kind === "request") return;
  const read = kind === "computer" ? c.fingerprint(row.sign_pub, row.enc_pub) : S.phone.openDeposit(row).then(async bytes => {
    try { return await (row.suggested?.type ? itemHint(row.suggested.type, bytes) : valueHint(bytes)); } finally { bytes.fill(0); }
  });
  read.then(text => { review.proof = text; }, err => { review.problem = errorText(err); })
    .then(() => { if (S.review === review) render(); });
}
function finishReview(work, message) {
  return act(async () => { await work(); goTo("home"); }, message);
}
function receipt(label, ...content) {
  return div("receipt", legend(label), content);
}
function reviewPage() {
  const r = S.review.row;
  const kind = S.review.kind;
  const current = queue().find(item => item.kind === kind && item.row.id === r.id);
  if (!current || JSON.stringify(current.row) !== JSON.stringify(r)) {
    return sheet(back(), title("Review ended"), p("The hub’s record changed. Return to the post for the current queue."));
  }
  if (kind === "request") return requestPage(r);
  if (kind === "computer") return sheet(back(), legend("Pairing request"), title("Compare fingerprints"),
    receipt("Name supplied by computer", el("strong", {}, r.name)),
    p("Read the fingerprint on the computer that ran the join command. Every group must match before you pair it."),
    el("div", { id: "fingerprint", class: "code" }, S.review.proof || S.review.problem || "Reading keys…"),
    checkbox("matched", "I compared every group", S.review.matched, value => { S.review.matched = value; render(); }, !S.review.proof),
    button("pair", "Pair this computer", () => finishReview(() => S.phone.approveDevice(r), "Computer paired."), "primary",
      { disabled: S.busy || !S.review.proof || !S.review.matched }),
    p("Refusing this computer also revokes all open leases.", "small"),
    button("refuse-pair", "Refuse pairing", () => finishReview(() => S.phone.removeDevice(r.id), "Pairing refused."), "danger-link wide"));
  const d = S.review.policy;
  const exists = S.remote.secrets.some(s => s.id === r.name);
  // Only a use that was on screen from the start, or that was added by a tap: nothing changes under a finger.
  const waiting = Phone.pendingUse(r, S.remote.requests);
  const use = waiting?.id === S.review.use ? waiting : undefined;
  let refusal = null, max = 0;
  if (use) {
    try {
      const wanted = policy(d);
      max = wanted.maxSecs;
      refusal = Phone.refusal(use, d.type ? { modes: [itemMode(d.type)], hosts: [] } : { ...wanted, hosts: wanted.hosts.map(h => h.toLowerCase()) }, S.phone.state.computers[use.computer]);
    } catch (error) { refusal = errorText(error); }
  }
  const { selected, options } = durations(use, max);
  return sheet(back(), legend(d.type ? "Incoming " + (typeLabels[d.type] || "item") : "Incoming key"), title(r.name, "mono"),
    p("Submitted by " + S.phone.computerName(r.computer) + ". Compare this hint with the original value."),
    receipt("Opened on this phone", el("strong", { id: "value-hint", class: "mono" }, S.review.proof || S.review.problem || "Opening key…")),
    el("h2", {}, "Storage policy"), p("Review the computer’s suggested settings before saving.", "small"),
    policyFields(d), exists && p("Saving replaces the existing key with this name.", "error"),
    waiting && !use && button("add-use", "A use of this key is waiting. Review it here", () => { S.review.use = waiting.id; render(); }, "wide"),
    use && [el("h2", {}, "First use"), p("The same computer wants to use this key now.", "small"),
      usePart(use, { type: d.type, fields: d.fields, hosts: d.hosts.split(",").map(h => h.trim()).filter(Boolean) }),
      refusal ? p(refusal, "notice error") : [durationPart(options, selected, max),
        button("accept-and-grant", (exists ? "Replace key and allow " : "Save key and allow ") + (selected ? duration(selected) : "one use"), () => finishReview(() =>
          S.phone.storeDeposit(r, policy(d), { request: use, choice: selected ? { secs: selected } : { once: true } }), "Key saved and access granted."),
        exists ? "destructive" : "primary", { disabled: S.busy || !S.review.proof })]],
    button("accept-key", (exists ? "Replace stored key" : "Accept and save key") + (use ? " only" : ""), () => finishReview(() => S.phone.storeDeposit(r, policy(d)), "Incoming key saved."),
      use ? "wide" : exists ? "destructive" : "primary", { disabled: S.busy || !S.review.proof }),
    button("discard-key", "Discard incoming key", () => finishReview(() => S.phone.rejectDeposit(r, exists ? undefined : waiting), "Incoming key discarded."), "danger-link wide"));
}
function readMeta(secret) {
  try { return JSON.parse(secret?.meta); } catch { return null; }
}
/** The grant durations a key's limit leaves, and the one to start with. */
function durations(r, max) {
  const options = [0, ...new Set([900, 3600, max].filter(n => n > 0 && n <= max).sort((a,b) => a-b))];
  const requested = !r || r.once ? 0 : Math.min(r.secs, max);
  // Start with a single use if no timed preset fits the requested duration.
  return { options, selected: options.includes(S.review.seconds) ? S.review.seconds : options.filter(n => n <= requested).at(-1) || 0 };
}
function durationPart(options, selected, max) {
  return [el("fieldset", {}, el("legend", {}, "Grant duration"), div("choices", options.map(secs =>
    button("duration-" + secs, secs ? duration(secs) : "One use", () => { S.review.seconds = secs; render(); }, "",
      { "aria-pressed": String(selected === secs) })))),
  p("Key limit · " + duration(max) + (selected ? "" : ". One use expires after " + duration(Math.min(300, max)) + "."), "small")];
}
/** What a request asks for: the use, its target and the agent's own words. */
function usePart(r, meta) {
  return [legend(modeLabels[r.mode] || r.mode), code(r.target),
    itemLabel(meta) && p(itemLabel(meta), "small mono literal"),
    r.mode === "ssh" && p("The command above decides where it signs in. Check the destination yourself.", "small"),
    !["run", "ssh", "otp"].includes(r.mode) && Array.isArray(meta?.hosts) && !meta.hosts.length && p("This key has no host limit. Check the destination yourself.", "small error"),
    p("Requested duration · " + (r.once ? "one use" : duration(r.secs)), "small"),
    div("quote", legend("Agent’s words"), el("blockquote", { id: "agent-reason", class: "literal", dir: "auto" }, r.reason || "(No reason supplied)"))];
}
function requestPage(r) {
  const meta = readMeta(S.remote.secrets.find(s => s.id === r.secret_id));
  const max = meta?.max_lease_secs;
  const device = S.remote.devices.find(d => d.id === r.computer);
  const pinned = S.phone.state.computers[r.computer];
  const match = device?.status === "active" && pinned && !S.phone.keyChanged(device);
  const refusal = !match ? "The computer’s current keys could not be matched to a paired computer." :
    !Array.isArray(meta?.modes) || !Array.isArray(meta?.hosts) || !Number.isSafeInteger(max) || max < 1 ?
    "A usable key policy is missing." : Phone.refusal(r, meta, pinned);
  const { options, selected } = durations(r, max);
  const label = selected ? "Grant " + duration(selected) : "Grant one use";
  return sheet(back(), legend("Access request"), title(r.secret_id, "mono"),
    div(match ? "receipt verified" : "receipt unverified",
      legend([icon(match ? "verified" : "warning"), match ? "Paired keys match" : "Computer unverified"]),
      el("strong", {}, S.phone.computerName(r.computer)),
      p(["Session", r.session || "unspecified"].join(" · "), "small mono literal")),
    usePart(r, meta),
    refusal ? p(refusal, "notice error") : [durationPart(options, selected, max),
      button("grant", label, () => finishReview(() => S.phone.decide(r, selected ? { secs: selected } : { once: true }), "Access granted."), "primary")],
    button("refuse-access", "Refuse access", () => finishReview(() => S.phone.decide(r, null), "Access refused."), "danger-link wide"));
}
function confirmAction(from, heading, detail, label, operation, success, after = from) {
  goTo("confirm");
  S.confirm = { from, heading, detail, label, operation, success, after };
  S.message = "";
  render(true);
}
function confirmationPage() {
  const { from, heading, detail, label, operation, success, after } = S.confirm;
  return sheet(legend([icon("warning"), "Confirm change"]), title(heading), p(detail),
    button("confirm-action", label, () => act(async () => { await operation(); goTo(after); }, success), "destructive"),
    go("keep-current", "Keep as is", from, "wide"));
}
function leaseRow(lease, issued) {
  const remaining = Math.max(1, lease.expires_at - issued.at);
  return el("article", { class: "group", "data-lease": lease.lease_id, "data-expires": lease.expires_at },
    div("line", el("h3", { class: "mono" }, lease.secret_id), el("time", { class: "timer", "aria-label": "Time remaining" })),
    el("progress", { max: remaining, value: remaining, "aria-label": "Lease time remaining" }),
    p(S.phone.computerName(lease.computer) + (issued.type === "access_opened" ? " · any agent, opened ahead" : issued.session ? " · " + issued.session : ""), "small mono literal"),
    p((modeLabels[issued.mode] || issued.mode || "Access") + (issued.target ? " · " + issued.target : ""), "small literal"),
    p(lease.uses + (lease.uses === 1 ? " use" : " uses") + (lease.max_uses ? " of " + lease.max_uses : "") +
      (lease.last ? " · " + lease.last : ""), "small literal"),
    button("close-" + lease.lease_id, "End lease", () => confirmAction("home", "End this lease?",
      "Close access to " + lease.secret_id + " for " + S.phone.computerName(lease.computer) + ".",
      "End this lease", () => S.phone.revoke({ lease_id: lease.lease_id }), "Lease revoked."), "danger-link"));
}
function homePage() {
  const waiting = queue(), leases = liveLeases(S.events), issued = new Map(S.events.filter(e => e.type === "request_approved" || e.type === "access_opened").map(e => [e.lease_id,e]));
  const next = waiting[0];
  return div("layout", div("plate", legend(S.syncError ? "Last known state" : "Decision queue"),
    div("state-title", el("span", { id: "waiting-count", class: "count" }, String(waiting.length).padStart(2, "0")), title("waiting")),
    p(next ? ({ request: "Key access", computer: "Computer pairing", deposit: "Incoming key" }[next.kind] + " · " +
      (next.row.secret_id || next.row.name)) : "No decisions pending."),
    elevation(leases.length > 0, !!next, leases.length + (leases.length === 1 ? " lease" : " leases")),
    next && button("review-next", "Review next item", () => beginReview(next))),
    div("column", el("section", { id: "live-leases" },
      div("section-head", el("h2", {}, "Open leases"), leases.length > 0 && button("close-all", "End all leases", () =>
        confirmAction("home", "End every lease?", "Every computer loses its current access to every key.",
          "End every lease", () => S.phone.revoke({ all: true }), "All leases revoked."), "danger-link")),
      leases.length ? leases.map(l => leaseRow(l, issued.get(l.lease_id))) : p("All leases are closed.", "empty")),
      el("nav", { class: "directory", "aria-label": "Vault management" }, div("section-head", el("h2", {}, "Post controls")),
        go("open-keys", "Key inventory", "keys"), go("open-devices", "Device roster", "devices"),
        go("open-log", "Event journal", "log"), go("open-settings", "Phone settings", "settings")),
      !S.gateInfo?.prf && p("This vault relies on the browser’s device key. Passkey encryption is unavailable.", "small")));
}
function tick() {
  const now = Math.floor(Date.now() / 1000);
  for (const node of app.querySelectorAll("[data-expires]")) {
    const left = Number(node.dataset.expires) - now;
    if (left <= 0) { render(); return; }
    const timer = node.querySelector("time");
    timer.textContent = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
    timer.dateTime = "PT" + left + "S";
    node.querySelector("progress").value = left;
  }
}
function keysPage() {
  const keys = S.remote.secrets;
  return sheet(back(), title("Key inventory"),
    keys.length ? keys.map(key => {
      const meta = readMeta(key);
      return el("article", { class: "group", "data-key": key.id },
        el("h2", { class: "mono" }, key.id),
        p(meta?.type ? [itemLabel(meta) || meta.type, "Limit " + duration(meta.max_lease_secs)].join(" · ") : meta ? [meta.modes?.join(" / "), meta.hosts?.length ? meta.hosts.join(", ") : "any host", "Limit " + duration(meta.max_lease_secs)].filter(Boolean).join(" · ") : "Unreadable policy", "small mono"),
        button("delete-" + key.id, "Delete key", () => confirmAction("keys", "Delete this key?", key.id + " will be erased. Its open leases will be revoked.",
          "Permanently delete key", () => S.phone.deleteSecret(key.id), "Key erased."), "danger-link"));
    }) : p("The vault has no keys. Save one here or send one from a paired computer."),
    button("new-key", "Enter a new key", () => { goTo("add"); S.add = policyDraft({ modes: ["http"] }); S.message = ""; render(true); }, "primary"));
}
async function readFile(d, file) {
  d.bytes = null;
  S.message = "";
  if (file && file.size <= MAX_ITEM_BYTES) {
    d.bytes = new Uint8Array(await file.arrayBuffer());
    d.fields.filename = file.name;
  } else if (file) {
    S.message = "That file is larger than 64 KiB.";
    S.error = true;
  }
  render();
}
function addPage() {
  const d = S.add;
  const save = async () => {
    if (d.type === "file" ? !d.bytes : !d.value) throw new Error(d.type === "file" ? "Choose the file to save." : "Enter the value to save.");
    const bytes = d.type === "file" ? d.bytes : c.utf8(d.value);
    await S.phone.addSecret(d.name.trim(), policy(d), bytes);
    bytes.fill(0);
    d.value = ""; d.bytes = null; goTo("keys");
  };
  return sheet(back("keys", "Back to inventory"), title("New vault key"),
    field("key-name", "Key identifier", d, "name", { class: "mono", placeholder: "stripe.prod", maxlength: "64" }),
    el("fieldset", {}, el("legend", {}, "Kind"), div("choices", Object.entries(typeLabels).map(([type, label]) =>
      button("type-" + (type || "value"), label, () => { d.type = type; d.value = ""; d.bytes = null; render(); }, "", { "aria-pressed": String(d.type === type) })))),
    d.type === "ssh" ? field("key-value", "Private key (OpenSSH format, no passphrase)", d, "value", { class: "mono", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" }, "textarea") :
    d.type === "file" ? [el("label", { class: "field", for: "key-file" }, el("span", {}, "File, up to 64 KiB"),
      el("input", { id: "key-file", type: "file", disabled: S.busy, onchange: e => readFile(d, e.target.files[0]) })),
      d.bytes && p(d.fields.filename + " · " + d.bytes.length + " bytes", "small mono")] :
    d.type === "totp" ? field("key-value", "Setup key or otpauth:// address", d, "value", { type: "password", autocomplete: "off" }) :
    field("key-value", d.type === "login" ? "Password" : "Secret value", d, "value", { type: "password", autocomplete: "new-password" }),
    policyFields(d), button("save-key", "Save new key", () => {
      const name = d.name.trim();
      if (S.remote.secrets.some(key => key.id === name)) {
        confirmAction("keys", "Replace this key?", "Saving will overwrite the value and policy for " + name + ".",
          "Replace stored key", save, "Key replaced.");
      } else {
        act(save, "New key saved.");
      }
    }, "primary"));
}
function devicesPage() {
  return sheet(back(), title("Device roster"), S.remote.devices.map(dev => {
    const phone = dev.kind === "phone", pending = dev.status === "pending";
    const status = phone ? "Vault phone" : pending ? "Waiting for comparison" : S.phone.keyChanged(dev) ? "Key mismatch · unverified" :
      dev.admitted === false ? "Paired · waiting for the hub’s host" : "Paired keys match";
    return el("article", { class: "group", "data-device": dev.id }, legend(status), el("h2", {}, dev.name), code(dev.id),
      dev.mac_approval && button("disable-mac-" + dev.id, "Turn off Mac approval", () => confirmAction("devices", "Turn off Mac approval?",
        "New requests will need this phone. The Mac stays paired.", "Turn off",
        () => S.phone.disableMacApproval(dev.id), "Mac approval turned off."), "danger-link"),
      !phone && !pending && button("remove-" + dev.id, "Remove computer", () => confirmAction("devices", "Remove this computer?",
        dev.name + " must pair again. Removing it also revokes every open lease.", "Remove and revoke leases",
        () => S.phone.removeDevice(dev.id), "Computer removed."), "danger-link"),
      pending && button("inspect-" + dev.id, "Compare fingerprint", () => beginReview({ kind: "computer", row: dev }), "quiet wide"));
  }), button("scan-computer", "Scan a computer’s code", () => { goTo("scan"); S.scan = { pasted: "" }; S.message = ""; render(true); startCamera(); }, "primary"),
    button("make-invite", "Use a typed invite instead", () => act(async () => {
      const token = await S.phone.invite(); goTo("invite"); S.invite = "secret-agent join " + token;
    }), "wide"));
}
// ---- pairing by scanning the code a computer shows
let camera = null;
function stopCamera() {
  if (!camera) return;
  clearInterval(camera.timer);
  camera.stream?.getTracks().forEach(track => track.stop());
  camera = null;
}
async function readCode(text) {
  try {
    const local = text.startsWith("sa-mac1.");
    const found = local ? await S.phone.readMacCode(text) : await S.phone.readPairCode(text);
    stopCamera();
    S.scan = { found, local, pasted: "" };
    S.message = "";
  } catch (err) {
    S.message = errorText(err);
    S.error = true;
  }
  render(true);
}
async function startCamera() {
  const mine = camera = { video: el("video", { id: "viewfinder", class: "viewfinder", playsinline: true, muted: true, "aria-label": "Camera view" }), timer: 0, stream: null };
  try {
    if (!navigator.mediaDevices?.getUserMedia) throw new Error("no camera");
    mine.stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
    if (camera !== mine) { mine.stream.getTracks().forEach(track => track.stop()); return; }
    mine.video.srcObject = mine.stream;
    await mine.video.play().catch(() => {});
    let detect;
    if ("BarcodeDetector" in window) {
      const detector = new BarcodeDetector({ formats: ["qr_code"] });
      detect = async () => (await detector.detect(mine.video))[0]?.rawValue;
    } else {
      // No built-in reader (Safari): use the bundled one.
      if (!window.jsQR) await new Promise((resolve, reject) => document.head.append(el("script", { src: "jsqr.js", onload: resolve, onerror: reject })));
      const canvas = document.createElement("canvas"), ctx = canvas.getContext("2d", { willReadFrequently: true });
      detect = async () => {
        const w = mine.video.videoWidth, h = mine.video.videoHeight;
        if (!w) return null;
        const scale = Math.min(1, 720 / Math.max(w, h));
        canvas.width = Math.round(w * scale); canvas.height = Math.round(h * scale);
        ctx.drawImage(mine.video, 0, 0, canvas.width, canvas.height);
        const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
        return window.jsQR(image.data, image.width, image.height, { inversionAttempts: "dontInvert" })?.data;
      };
    }
    let busy = false;
    mine.timer = setInterval(async () => {
      if (busy || camera !== mine) return;
      busy = true;
      try {
        const text = await detect();
        if ((text?.startsWith("sa2.") || text?.startsWith("sa-mac1.")) && camera === mine) await readCode(text);
      } catch { /* a frame that would not decode */ } finally { busy = false; }
    }, 250);
    if (S.screen === "scan") render();
  } catch (err) {
    if (camera === mine) camera = null;
    if (S.scan) S.scan.cameraError = err?.name === "NotAllowedError" ? "Camera access was refused. Allow it in the phone’s settings, or paste the code." :
      "No camera is available here. Paste the code instead.";
    if (S.screen === "scan") render();
  }
}
function scanPage() {
  const found = S.scan.found;
  if (found && S.scan.local) return sheet(back("devices", "Back to roster"), legend("Mac approval"), title("Let this Mac approve requests?"),
    receipt("Paired computer", el("strong", {}, found.name)),
    p("This gives the Mac access to the vault key after local authentication. It can approve its own requests without this phone. Only continue if you opened this code in Secret Agent on a Mac you trust."),
    receipt("Match this fingerprint on the Mac", el("strong", { id: "fingerprint", class: "mono" }, found.fingerprint)),
    checkbox("mac-match", "I checked every group on my Mac", !!S.scan.matched, value => { S.scan.matched = value; render(); }),
    button("allow-mac", "Allow Mac approval", () => act(async () => {
      await S.phone.enableMacApproval(found); goTo("devices");
    }, "Mac approval enabled."), "primary", { disabled: S.busy || !S.scan.matched }),
    button("cancel-mac", "Cancel", () => goTo("devices"), "wide"));
  if (found) return sheet(back("devices", "Back to roster"), legend("Read from its screen"), title("Pair this computer?"),
    receipt("Name supplied by computer", el("strong", { id: "scanned-name" }, found.name)),
    p("The code carried this computer’s keys, so there is no fingerprint to compare. Pair it only if you just scanned the screen of a computer you control."),
    receipt("Key fingerprint", el("strong", { id: "fingerprint", class: "mono" }, found.fingerprint)),
    button("pair-scanned", "Pair this computer", () => act(async () => { await S.phone.pairScanned(found); goTo("devices"); }, "Computer paired."), "primary"),
    button("scan-again", "Scan a different code", () => { S.scan = { pasted: "" }; S.message = ""; render(true); startCamera(); }, "wide"));
  if (camera) queueMicrotask(() => camera?.video.play().catch(() => {}));
  return sheet(back("devices", "Back to roster"), legend("Pair a computer"), title("Scan its code"),
    p("On the computer, run “secret-agent pair” or open the desktop app. Point this phone at the code it shows."),
    camera ? div("scanner", camera.video) : p(S.scan.cameraError || "Starting the camera…", S.scan.cameraError ? "notice error" : "notice"),
    field("pair-code", "No camera? Paste the code", S.scan, "pasted", { class: "mono", placeholder: "sa2.…" }, "textarea"),
    button("read-code", "Read pasted code", () => readCode(S.scan.pasted), "wide"));
}
function invitePage() {
  return sheet(back("devices", "Back to roster"), legend("Pair a computer"), title("Run the invite"),
    p("Run this command on the computer you want to pair. Return to the post to compare fingerprints."),
    el("code", { id: "invite-command", class: "command" }, S.invite),
    button("copy-invite", "Copy join command", () => act(async () => {
      if (!navigator.clipboard) throw new Error("Select the command and copy it manually.");
      await navigator.clipboard.writeText(S.invite);
    }, "Join command copied."), "primary"), go("invite-home", "Return to post", "home", "wide"));
}
function settingsPage() {
  const label = { on: "Enabled", off: "Disabled", blocked: "Blocked in phone settings",
    checking: "Checking availability…", unsupported: "Unavailable in this browser" }[S.push];
  const on = S.push === "on";
  return sheet(back(), title("Phone settings"), receipt("Connected hub", code(S.phone.state.hub)),
    receipt("Vault protection", p(S.gateInfo?.prf ? "This device key and a passkey unlock protect the vault key." :
      "This browser’s device key protects the vault key.")),
    el("h2", {}, "Request notifications"), p(label),
    S.push === "blocked" && p("Allow notifications in this phone’s settings to receive requests.", "small"),
    S.push === "unsupported" && /iPhone|iPad/.test(navigator.userAgent) && !navigator.standalone &&
      p("Add this app to your Home Screen and open it there to receive alerts.", "small"),
    (on || S.push === "off") && button("toggle-push", on ? "Disable request alerts" : "Enable request alerts", () => act(async () => {
      await (on ? disablePush(S.phone) : enablePush(S.phone)); S.push = await pushState();
    }), "primary"),
    receipt("Delete this vault", p("Erases every key, computer and record of this vault, on the hub and on this phone. " +
      "The recovery code stops working. On a hub with accounts, your email address goes with your account’s last vault."),
      button("delete-vault", "Delete this vault", () => confirmAction("settings", "Delete this vault?",
        "Every key, paired computer, lease and event of this vault is erased from the hub and from this phone, and every computer " +
        "loses access at once. The recovery code will not bring it back.", "Delete the vault for good", deleteVault,
        "The vault was deleted from the hub and from this phone.", "setup"), "danger-link")));
}
/** After the hub has erased the vault: forget it here and start over. */
async function deleteVault() {
  await S.phone.deleteVault();
  const registration = await navigator.serviceWorker?.getRegistration().catch(() => null);
  await (await registration?.pushManager?.getSubscription().catch(() => null))?.unsubscribe().catch(() => {});
  generation++;
  Object.assign(S, { phone: null, remote: null, events: [], syncError: "", recovery: "" });
  Object.assign(setup, { sent: false, restore: false });
  checkHub();
}
const eventNames = { request_created: "Access requested", request_approved: "Access granted", request_denied: "Access refused", access_opened: "Access opened ahead",
  request_cancelled: "Request closed", lease_used: "Lease used", lease_ended: "Lease closed", lease_revoked: "Lease revoked",
  secret_saved: "Key saved", secret_deleted: "Key erased", deposit_created: "Incoming key received", device_pending: "Pairing requested",
  device_approved: "Computer paired", device_admitted: "Computer admitted by hub host", device_removed: "Computer removed", vault_created: "Vault registered", vault_recovered: "Vault recovered" };
function logPage() {
  return sheet(back(), title("Event journal"), S.events.length ? el("ol", { class: "log" }, S.events.slice().reverse().map(e => {
    const date = new Date(e.at * 1000);
    return el("li", { "data-event": e.seq }, el("time", { datetime: date.toISOString() }, date.toLocaleDateString([], { month: "short", day: "numeric" }),
      el("br"), time(e.at)), div("", el("strong", { class: e.type === "request_denied" ? "error" : "" }, eventNames[e.type] || e.type),
        p([e.all ? "All leases" : e.secret_id || e.name || e.lease_id, e.mode, e.target, e.detail].filter(Boolean).join(" · "), "small mono literal")));
  })) : p("The hub has recorded no events."));
}
const pages = { setup: setupPage, recovery: recoveryPage, home: homePage, review: reviewPage, keys: keysPage,
  add: addPage, devices: devicesPage, scan: scanPage, invite: invitePage, settings: settingsPage, log: logPage, confirm: confirmationPage };
let lastPage = "";
function render(focusHeading = false) {
  const previous = document.activeElement;
  const id = previous?.id;
  const caret = previous?.matches("input,textarea") ? [previous.selectionStart, previous.selectionEnd] : null;
  const loading = S.screen === "loading" || (S.phone && !S.remote && S.screen !== "recovery");
  const page = loading ? "loading" : S.screen;
  const changed = lastPage !== page;
  lastPage = page;
  app.dataset.screen = page;
  const content = loading ? sheet(title("Connecting to vault…")) : pages[page]();
  app.replaceChildren(...[mast(), S.message && p(S.message, "notice" + (S.error ? " error" : "")),
    S.syncError && p("Hub update failed. " + S.syncError, "notice error"), content].filter(Boolean));
  app.querySelectorAll(".notice").forEach(node => node.setAttribute("role", "status"));
  if (changed || focusHeading) {
    document.getElementById("screen-title")?.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  } else if (id) {
    const replacement = document.getElementById(id);
    replacement?.focus({ preventScroll: true });
    if (replacement && caret && caret[0] != null) replacement.setSelectionRange(...caret);
  }
  if (page === "home") tick();
}
// Fetch subsequent event pages as well. Hosted hubs cap the size of a single reply.
let generation = 0;
async function refresh() {
  const version = ++generation;
  try {
    const [remote, first] = await Promise.all([S.phone.remote(), S.phone.events(S.events.at(-1)?.seq || 0)]);
    const events = [...first];
    let page = first;
    while (page.length >= 500) {
      page = await S.phone.events(page.at(-1).seq);
      events.push(...page);
    }
    if (version !== generation) return;
    const changed = S.syncError || events.length || JSON.stringify(remote) !== JSON.stringify(S.remote);
    S.remote = remote;
    S.events.push(...events);
    S.syncError = "";
    if (changed && !S.busy) render();
  } catch (err) {
    if (version !== generation) return;
    S.syncError = errorText(err);
    if (!S.busy) render();
  }
}
async function follow(phone) {
  while (S.phone === phone) {
    try {
      await phone.events(S.events.at(-1)?.seq || 0, 25);
      while (S.busy) await new Promise(resolve => setTimeout(resolve, 250));
      if (S.phone !== phone) return;
      await refresh();
    } catch (err) {
      if (S.phone !== phone) return;
      S.syncError = errorText(err);
      if (!S.busy) render();
      await new Promise(resolve => setTimeout(resolve, 4000));
    }
  }
}
async function connect() {
  S.gateInfo = await store.get("gate");
  pushState().catch(() => "unsupported").then(state => {
    S.push = state;
    if (S.screen === "settings") render();
  });
  await refresh();
  follow(S.phone);
}
async function start() {
  S.phone = await Phone.load(store, gate);
  goTo(S.phone ? "home" : "setup");
  render();
  if (S.phone) await connect();
  else checkHub();
}
if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
navigator.storage?.persist?.();
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && S.phone && !S.busy) {
    refresh();
    pushState().then(state => { S.push = state; if (S.screen === "settings") render(); }).catch(() => {});
  }
});
setInterval(tick, 1000);
start().catch(err => { S.message = errorText(err); S.error = true; render(); });
