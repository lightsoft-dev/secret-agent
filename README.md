# secret-agent

A secret manager for AI coding agents. By default, your phone holds the vault key and approves time-limited leases. You can also [authorize a trusted Mac](apps/mac/README.md) to approve a single use at a time. For HTTP calls, the daemon can send the credential directly so the agent never sees it.

Status: early. The hub, the computer side and the phone app (a PWA) work end to end.

## Parts

| Path | What | State |
| --- | --- | --- |
| `spec/PROTOCOL.md` | Formats and algorithms | draft |
| `core/` | Crypto and protocol: keys, sealing, recovery code, vault hierarchy, leases | works, tested |
| `hub/` | `secret-agent-hub`: self-hosted hub (SQLite). Stores ciphertext, relays requests | works |
| `agent/` | `secret-agent`: daemon, CLI and MCP server for macOS and Linux | works on macOS; Linux not yet tested |
| `pwa/` | The phone app, as a PWA for iPhone and Android | works; tested in Chrome with a virtual authenticator, not yet on a real phone |
| `hub-cf/` | The hub on Cloudflare Workers and Durable Objects, with accounts (email code), Web Push, and Apple push for the iPhone app (secrets `APNS_KEY`, `APNS_KEY_ID`, `APNS_TEAM_ID`). Runs `secret-agent.dev` | works, deployed; mail sending not set up yet |
| `site/` | The website at `secret-agent.dev` (English at `/`, Korean at `/ko/`; pricing, terms, refund and privacy pages at `/pricing`, `/terms`, `/refund`, `/privacy`; `robots.txt` and `sitemap.xml`) and the CLI installer `install.sh`, served by `hub-cf/` | deployed; in Google Search Console |
| `skills/` | The skill that teaches AI agents to use `secret-agent` | works; tried with Claude Code |
| `apps/ios/` | Native iPhone app (Swift): keys in the Secure Enclave | builds, protocol tested; little run on a real phone yet |
| `apps/mac/` | Menu bar app with a searchable key inventory and optional local approvals | works; ad-hoc signed builds only |
| `phone-sim/` | `secret-agent-phone`: the phone's role in a terminal, with keys in a file | works; for tests and for trying it without a phone |
| `design/` | UI mockups (open `design/index.html`) | mockups |

Not built yet: push for the self-hosted hub, an Android app, a browser-fill mode, typing an SSH key into the iPhone app itself (it can approve and store one that a computer sends), shared vaults and two-person approval, encrypted secret names.

## Try it

To use the hosted hub at `secret-agent.dev`, install the command line tool with `curl -fsSL https://secret-agent.dev/install.sh | sh` (macOS, or Linux untested) and follow [the website](https://secret-agent.dev/#start). To build everything yourself and run your own hub:

```
cargo build --release
B=target/release

# 1. a hub
$B/secret-agent-hub --listen 127.0.0.1:8787 --db hub.db &

# 2. the phone: open the app, create the vault, write down the recovery code.
#    For a first look, let the hub serve it (add `--pwa pwa` above) and open http://localhost:8787/app/
#    On a real phone the app needs HTTPS: see "The phone app" below.

# 3. this computer: it shows a code (in the terminal, or in the desktop app); in the phone app
#    open Device roster → Scan a computer's code
$B/secret-agent pair --hub http://localhost:8787
#    (without a camera: Device roster → Use a typed invite, then `secret-agent join sa1.…`
#     and compare the fingerprint on both)

# 4. store a secret: type it on this computer (it is sealed here for the phone, and stored
#    when you confirm it on the phone), or add it in the phone app
printf %s "$TOKEN" | $B/secret-agent add github --hosts api.github.com

# 5. use it
$B/secret-agent http --secret github --reason "List my repos" --minutes 15 https://api.github.com/user/repos
$B/secret-agent run --need db.password --reason "Run the migration" -- sh -c 'PGPASSWORD="$DB_PASSWORD" psql …'
$B/secret-agent status
$B/secret-agent revoke
```

A key can be used right after `add`, while it still waits on the phone. The phone then shows the key and its first use on one screen, and one tap, with one device unlock, stores the key and allows that use. Later uses ask as usual.

### Logins and one-time passwords

```
# Store: in the phone app (the iPhone app also scans a site's QR code), or from a computer
$B/secret-agent add shop.login --type login --username me@example.com --url https://shop.example < password.txt
$B/secret-agent add shop.otp --type totp < setup-key.txt      # the setup key, or the otpauth:// address

# Use: $NAME_USERNAME, $NAME_PASSWORD, $NAME_URL, and $NAME_CODE for a one-time password
$B/secret-agent run --need shop.login,shop.otp --reason "Export this week's orders" -- node export-orders.mjs
```

- A command gets one code, never the setup key that makes the codes. That stays in the daemon.
- The password itself does reach the command. The website is a note for the agent: **it does not limit where the password is sent.**
- Keeping a password and its one-time password in one vault means that whoever opens the vault has both.

### SSH keys and files

```
# Store: the key or file is read from standard input and sealed for the phone.
# The command prints the key's fingerprint (or the file's size) to compare on the phone.
$B/secret-agent add deploy.key --type ssh --host example.com --username git < ~/.ssh/id_ed25519
$B/secret-agent add gcp.sa --type file --filename sa.json < sa.json

# Use an SSH key: ssh, scp, git and rsync find it through SSH_AUTH_SOCK
$B/secret-agent run --need deploy.key --reason "Push the release tag" -- git push origin v1.2.0

# Use a file: its path is in $NAME_FILE
$B/secret-agent run --need gcp.sa --reason "List the buckets" --temp-files -- \
  sh -c 'GOOGLE_APPLICATION_CREDENTIALS="$GCP_SA_FILE" node list-buckets.mjs'
$B/secret-agent show deploy.key
```

- An SSH key stays in the daemon. The approved command gets a socket that signs SSH sign-ins and nothing else: no git commit signing, no `ssh-keygen -Y sign`. The socket closes when the command ends, when the lease ends, or when you revoke it. Ed25519, RSA and ECDSA keys work. Remove the passphrase from a copy of the key first.
- The host and user name of an SSH key are notes for the agent, in `$NAME_HOST`, `$NAME_USERNAME` and `$NAME_PORT`. **They do not limit where the key signs in.** Read the command on the phone before you approve it.
- An approval for one use lasts at most 5 minutes. Ask for `--minutes` when a command signs in later than that. Revoking a lease does not cut an SSH connection that is already open.
- A file is passed through a pipe that can be read once, so it never touches the disk. Programs that need a normal file take `--temp-files`: a file only you can read, removed when the command ends.
- An SSH key or a file can be up to 64 KiB.

### Teach your agent to use it

Install the [skill](skills/secret-agent/SKILL.md). It works in Claude Code, Codex, Cursor and other agents that read [Agent Skills](https://agentskills.io), and tells them how to ask, how to keep the number of approvals low, and what never to do with a value:

```
npx skills add lightsoft-dev/secret-agent -g
```

Leave out `-g` to install it in the current project only. Without Node, copy the folder `skills/secret-agent` into your agent's skills folder (`~/.claude/skills` for Claude Code). Then ask for what you need, such as "list my open pull requests on GitHub": the agent finds the key and your phone asks.

An agent that cannot run commands can use the MCP server (`secret-agent mcp`) instead, for example in Claude Code:

```
claude mcp add secret-agent -- /path/to/secret-agent mcp
```

## The phone app

`pwa/` is static files. A phone needs it over HTTPS, and passkeys need a real host name, so put the hub and the app behind an HTTPS address the phone can reach (a reverse proxy, a tunnel, or Tailscale's HTTPS). Then open it on the phone and add it to the home screen.

The vault key is sealed twice: to a key this browser generated and cannot export, and under a key that the passkey releases only after the device unlock (face, fingerprint or screen lock). A passkey synced to your other devices is therefore not enough to open the vault, and neither is this phone without its unlock.

Host the app somewhere other than the hub when the secrets matter: whoever serves the app's code can change it. `--pwa` on the hub is for trying it out.

Tests: `cargo test --workspace`, then after `cargo build`, `node pwa/test/e2e.mjs` (the app's protocol code against a real hub and daemon), `node pwa/test/admit.mjs`, `node agent/test/service.mjs` (installs the service on this computer and removes it: needs sudo without a password), `node pwa/test/items.mjs` (logins, one-time passwords, SSH keys and files, with sign-ins to a real `sshd`) and `node pwa/test/browser.mjs` (the app itself in headless Chrome). Run the Node tests with Node 22: on Node 18, `e2e.mjs` fails because `globalThis.crypto` is missing.

## What holds today

- The iPhone app can turn keys on ahead of time. Put keys in a group, then turn the group on for 1, 4 or 8 hours with one tap and one device unlock. Until then every agent on the group's computers can use its keys without asking, within each key's hosts and modes. The time you tap counts, even if a key's longest lease is shorter. Groups are kept on the phone only, so a new phone starts without them. When a key is used without asking, the phone gets a silent alert, at most one a minute for each key (Cloudflare hub only); the journal lists every use. For a key that commands may read, that means any command. The daemon holds the value in memory for that time. Turn it off from the phone, or with `secret-agent revoke NAME`.
- Any other lease is for one secret, one computer, one agent session, one mode and one target, and it ends: on time, after its uses, when the agent process exits, or when you revoke it from either side.
- The phone can delete its vault: Phone settings → Delete this vault, in the web app and the iPhone app, or `secret-agent-phone delete-vault --yes` in a terminal. The hub erases every key, device, request and event, the recovery code stops working, and every computer's daemon ends its leases.
- The hub cannot read a value, forge a lease, stretch one, or send one to another computer. The phone or its authorized Mac seals each value to the asking computer's key and signs the lease. The daemon checks both.
- Stored policy (allowed hosts and modes, the credential header, the maximum lease) is bound into the secret's ciphertext. The host list is optional: a key that names no hosts may be sent to any host, and the phone says so on every request for it.
- A self-hosted hub started with `--admit` adds a second check on new computers: after the phone approves one, it stays shut out until someone on the hub's host runs `secret-agent-hub devices` (it prints each fingerprint) and `secret-agent-hub admit ID`. `secret-agent-hub refuse ID` removes one. These commands work on the database file, so the admin is whoever can write it. The hosted hub at secret-agent.dev does not offer this.
- Redirects are not followed, and a secret is sent only over https (plain http is allowed to localhost for testing).

## Give the daemon an account of its own

```
sudo secret-agent service install
secret-agent pair
```

The daemon then runs as `_secretagent` (macOS, a LaunchDaemon) or `secret-agent` (Linux, a systemd service). It makes this computer's key itself and keeps it where only that account can read it, and it answers only the person who installed it. Programs running as you cannot read the key or the daemon's memory. Everything else works as before, the Mac app included.

- Everything is in `/var/db/secret-agent` (macOS) or `/var/lib/secret-agent` (Linux), in folders that only root can change. The daemon runs from its own copy of the program there: after you update `secret-agent`, install the service again. The enrollment stays.
- A computer that was enrolled before must be paired again, because programs could read the key it had. Remove the old entry on the phone afterwards.
- `sudo secret-agent service uninstall` removes the daemon, its account and the key. Use it, and then install again, to enroll in another vault.

## Move from assentd

```
secret-agent import assentd --dry-run     # what would move, and what stays
secret-agent import assentd
```

One approval in assentd hands the secrets over, and each is sealed for the phone at once; nothing is written down. In the iPhone app, **Save all** then stores them under one unlock, with the hosts, header and time limit each had. They keep their names. Descriptions do not move, because the hub could read them here. An SSH key, and a secret that assentd gives to no command, stay behind: the list says why. assentd keeps its copies until you delete them there.

## What does not hold yet

- Enabling local approval extends trust to the Mac. It can open the vault content key after local authentication. Removing access cannot erase copies. The app lock hides the inventory in the window, while the daemon can list key names and policies.
- The phone app's device key is protected by the browser, not by the phone's secure chip, and the app is as trustworthy as whoever serves it. Native apps would close both gaps.
- Unless you install the service (below), the daemon runs as your user, so an agent running as you can read its key file. Then, that an SSH key stays in the daemon protects against a leak through the command, not against a program that attacks the daemon.
- With the service too, a value that `run` hands to a command is in a process of yours. `http` and SSH keys do not have this gap. And any program running as you can ask the daemon, so a live lease can be used by one that claims the same session.
- The hub sees secret names and policy in plaintext, and speaks plain HTTP: put it behind HTTPS.

## License

Everything except the hub is under the Apache License 2.0 ([LICENSE](LICENSE)).

The hub (`hub/`) is under the GNU Affero General Public License v3.0 ([hub/LICENSE](hub/LICENSE)): if you run a modified hub as a service, you publish your changes.

Copyright 2026 the secret-agent contributors.
