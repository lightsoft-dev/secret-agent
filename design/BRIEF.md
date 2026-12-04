# Design brief: secret-agent (working name)

An open-source secret manager built for AI coding agents (Claude Code, Codex, Cursor, ...).

## What it is

- The master key lives **only on the user's phone** (Secure Enclave on iPhone, StrongBox/TEE on Android). It never syncs to a computer or the cloud.
- Agents run on computers (macOS, Linux). They ask for a secret; the user approves on the phone.
- Approval grants a **time-boxed lease**: "once", "15 min", "1 hour", "until this agent session ends" (each secret has a maximum). When the lease ends, the agent must come back to the phone. This is the core idea: time limits force the phone back into the loop.
- Where possible the value never reaches the agent: the local daemon makes the HTTP call itself, signs with SSH keys through an agent socket, or fills a browser password field. Only `run` hands a value to a command (and masks it in output).
- A hub relays encrypted requests between computers and phones. It only ever sees ciphertext. Users can self-host the hub or use a hosted cloud (on Cloudflare).
- Teams: shared vaults, roles, two-person approval for production secrets.
- Difference from classic password managers: they trust the computer and unlock for a whole terminal session; this tool assumes the computer (where agents run) can be compromised, so every use goes back to the phone or to a short lease approved on the phone.

## Surfaces to design

Write static, self-contained HTML/CSS mockups (no external assets, system fonts, inline SVG icons only) into this `design/` folder. One file per surface, plus `design/index.html` that links to all of them. Support light and dark (`prefers-color-scheme`). UI copy in English.

1. **Phone app** (`phone.html`): show the screens side by side in phone frames (iOS look; note Android differences in a caption).
   - Approval request: agent (e.g. "Claude Code", session and process), computer (verified name), secret name, what it will do (HTTP to `api.stripe.com` / run a command / SSH to host / fill a password), the agent's own reason clearly labelled as written by the agent, a lease picker (Once, 15 min, 1 h, This session; longer options disabled above the secret's maximum), Approve with Face ID, Deny.
   - Active leases: each with a live countdown ring, computer, agent session, uses so far, Revoke; "Revoke all" at the top.
   - Confirm a new key (registered from a computer): name, type, verified source (computer, app, or "captured from console.aws.amazon.com" by the browser extension), value hint (length and last 4 characters only), proposed policy the user can tighten, Store with Face ID.
   - Activity: timeline of uses, approvals, denials.
   - Devices and members: computers, phones, members, "Add a computer" with a fingerprint to compare.
   - First run: create the vault on this phone, then show the recovery code (52 characters, groups of 4) once.
2. **Computer** (`computer.html`):
   - macOS menu bar popover: status, active leases with countdowns, pending requests shown read-only with "Approve on your phone", "Revoke all", and "Add a key" (paste or drop a file; it is sealed for the phone on this computer). There is deliberately no approve button on the computer.
   - Linux: the same information as a terminal view (`secret-agent status`).
   - Terminal: what an agent sees while waiting ("Waiting for approval on iPhone ... lease 15 min") and after approval or denial.
3. **Website** (`landing.html`): landing page for the open-source project and the hosted cloud. Hero, how it works (computer asks, phone approves, lease expires), the three use modes, self-host vs cloud, security model (zero-knowledge hub, keys only on the phone), quick start for agents (`npx`/`brew` install, MCP config snippet). Compare against "traditional password managers" in general terms only; do not name or imitate any real company or product.

## Look and feel

- Calm, precise, trustworthy: a security tool people approve things in many times a day. No hype, no gradients-for-decoration.
- Time is the signature visual: countdown rings and lease bars should feel native to the product.
- One accent colour for "approve/active", a clear warning colour for production secrets and for agent-written text.
- Large tap targets on the phone; approval must be readable at a glance in under two seconds.

## Deliverables

- `design/index.html`, `design/phone.html`, `design/computer.html`, `design/landing.html`
- `design/DESIGN_NOTES.md`: colour and type tokens, components, and why the key screens look the way they do.
- Do not create or change files outside `design/`.
