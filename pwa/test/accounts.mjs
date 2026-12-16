// Accounts on a hub that asks for them. Start one first:
//   cd hub-cf && wrangler dev --port 18871 --var REQUIRE_ACCOUNT:1 --var DEV_SHOW_CODES:1
//   HUB_URL=http://127.0.0.1:18871 node pwa/test/accounts.mjs
import assert from "node:assert/strict";
import { Phone } from "../phone.js";

const HUB = process.env.HUB_URL || "http://127.0.0.1:18871";
const memory = () => { const m = new Map(); return { get: async (k) => m.get(k), set: async (k, v) => void m.set(k, v) }; };
const gate = { kek: async () => null };
const email = `test-${Date.now()}@example.com`;

assert.equal((await Phone.hubInfo(HUB)).account_required, true);

// No vault without an account.
await assert.rejects(Phone.create({ hub: HUB, name: "p", store: memory(), gate }), /needs an email address/);
await assert.rejects(Phone.sendCode(HUB, "not-an-email"), /does not look like an email/);

// A wrong code is refused and counted; the right one makes the vault.
let sent = await Phone.sendCode(HUB, email);
assert.match(sent.dev_code, /^\d{6}$/);
const wrong = sent.dev_code === "000000" ? "000001" : "000000";
await assert.rejects(Phone.create({ hub: HUB, name: "p", store: memory(), gate, account: { email, code: wrong } }), /not right/);
const { phone, recovery } = await Phone.create({ hub: HUB, name: "p", store: memory(), gate, account: { email: email.toUpperCase(), code: sent.dev_code } });
assert.equal((await phone.remote()).devices.length, 1);
console.log("ok  a vault needs an email code; a wrong code is refused");

// A code works once.
await assert.rejects(Phone.create({ hub: HUB, name: "p", store: memory(), gate, account: { email, code: sent.dev_code } }), /expired/);

// Five wrong tries burn a code.
sent = await Phone.sendCode(HUB, email);
for (let i = 0; i < 5; i++) await assert.rejects(Phone.create({ hub: HUB, name: "p", store: memory(), gate, account: { email, code: wrong } }), /not right/);
await assert.rejects(Phone.create({ hub: HUB, name: "p", store: memory(), gate, account: { email, code: sent.dev_code } }), /too many wrong tries/);
console.log("ok  a code works once and is burned after five wrong tries");

// An account holds five vaults. (Codes are limited too: five an hour to one address.)
const other = `limit-${Date.now()}@example.com`;
for (let i = 0; i < 5; i++) {
  const s = await Phone.sendCode(HUB, other);
  await Phone.create({ hub: HUB, name: "p" + i, store: memory(), gate, account: { email: other, code: s.dev_code } });
}
await assert.rejects(Phone.sendCode(HUB, other), /too many codes/);
console.log("ok  five codes an hour to one address");

// Restoring needs the recovery code, not the account.
const restored = await Phone.restore({ hub: HUB, name: "new", recovery, store: memory(), gate });
assert.equal((await restored.remote()).devices.length, 1);
console.log("ok  restore works with the recovery code alone");

// Deleting the vault erases it, with the account it was the last vault of.
await restored.deleteVault();
await assert.rejects(restored.remote(), /unknown device/);
await assert.rejects(Phone.restore({ hub: HUB, name: "x", recovery, store: memory(), gate }), /does not match/);
console.log("ok  a deleted vault is gone, recovery code and all");
