# Brief: a new interface for the secret-agent phone app

Rebuild the interface of the phone app in `pwa/` from scratch. This is the real app, not a mockup.

## What must not change

- `pwa/phone.js` and `pwa/crypto.js`: the protocol and the crypto. Do not edit them. Read `phone.js` to see what the app can do (`Phone.create`, `restore`, `hubInfo`, `sendCode`, `remote`, `events`, `decide`, `approveDevice`, `removeDevice`, `addSecret`, `deleteSecret`, `openDeposit`, `storeDeposit`, `rejectDeposit`, `revoke`, `invite`, `keyChanged`, `Phone.refusal`, `valueHint`, `liveLeases`).
- In `pwa/app.js`, keep the storage (`store`, IndexedDB), the `gate` (passkey), and the notification functions (`pushState`, `enablePush`, `disablePush`) working as they are. Everything that draws the screen is yours to replace.
- `pwa/sw.js`, the manifest and the icons stay. No build step, no dependencies, no external assets or fonts: plain ES modules, one `index.html`, CSS inside it. The Content-Security-Policy allows only same-origin scripts and inline styles.
- Every function of the current app must still be reachable: create a vault (with email and code when the hub asks for an account), restore with a recovery code, the self-hosted hub address as an advanced setting, show the recovery code once, decide a request (once / 15 min / 1 h / the key's maximum, never above the maximum), allow or refuse a computer after comparing its fingerprint, confirm or discard a key sent from a computer (value hint, editable policy), live leases with time left and revoke / revoke all, list / add / delete keys, list / remove devices, the invite for a new computer, the activity log, notifications on and off.

## What must be new

The current interface must not be recognisable in the new one. Change the information architecture, the layout, the visual language and every piece of wording.

- Do not use a five-tab bar with Requests / Leases / Keys / Devices / Activity, and do not show a stack of bordered cards with label–value rows.
- Design around one idea: **the phone is a guard post.** The home screen answers one question at a glance: is anything asking to get in, and what is open right now. A decision takes the whole screen, one at a time, like signing for a delivery: who is asking, for what, to do what, for how long. Nothing else competes with it.
- Time is the material: an open lease should look like something that is running out.
- Write all copy fresh. Short, plain, exact. Never say "Face ID": phones differ, say "unlock" or nothing. Text an agent wrote (its reason) must always be visibly marked as the agent's words, not the app's.

## The feeling: this is strong security

It should feel like equipment built for a serious job, the way a hardware security key, a bank vault door or an aircraft instrument feels: precise, quiet, certain. Not a friendly consumer app, not hacker-movie neon, no padlock clip art, no gradients or glow for decoration.

- Exactness is the aesthetic: monospaced figures for times, fingerprints and identifiers; hairline rules; a strict grid; states that are unmistakable (waiting / open / closed / refused).
- Trust comes from showing what was verified and what was only claimed, and from never hiding what a button will do.
- Dangerous or irreversible actions look and read differently from routine ones.
- Works in light and dark. Large touch targets. Readable in two seconds. Respect reduced motion. Keep a visible keyboard focus.

## Deliverables

- `pwa/index.html` and `pwa/app.js` rewritten (you may add more `.js` modules beside them).
- `design/NOTES-v2.md`: the structure you chose and why, the colour and type tokens, and a list of every button label and element id a test would need (the current browser test `pwa/test/browser.mjs` clicks buttons by their text; I will update it from your list).
- Check your work by reading it carefully: you may not be able to open a browser or a network port here. Make sure every `import` resolves and nothing references a removed function.
- Do not create or change files outside `pwa/` and `design/`. Do not commit.
