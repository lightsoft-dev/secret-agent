---
name: secret-agent
description: Use whenever a task needs a credential (an API key, token, password, webhook URL, database login, a website login, a one-time password for two-step sign-in, an SSH key for ssh, git, scp or rsync, or a secret file such as a service-account JSON or .pem key), creates a new one, or when the user mentions secret-agent. Secrets are in the secret-agent vault and are released only after the user approves on their phone. Use this instead of asking the user to paste a secret, reading .env or credential files, or printing a value.
license: Apache-2.0
compatibility: Needs the secret-agent command line tool on macOS or Linux, paired with the user's phone.
---

# secret-agent: use secrets the user approves on their phone

The user's secrets are in a vault whose key is on their phone. You ask for a use, they approve it
there, and the access ends by itself. You see names and policies, never values.

## Start here

1. `secret-agent ls` lists the secrets: name, allowed modes, longest lease, and hosts. Run it before
   you ask the user for any credential. `secret-agent show NAME` gives one secret in full.
2. If the command is not found, try `~/.local/bin/secret-agent` and, on a Mac,
   `"/Applications/Secret Agent.app/Contents/MacOS/secret-agent"`. If there is none, or it exits
   with 78 (this computer is not paired), read [references/setup.md](references/setup.md).

If you have the MCP tools `list_secrets`, `http_request`, `run_command` and `lease_status`, they do
the same as the commands below, and the same rules apply.

## Pick the way to use it

**An API call: `http`.** The daemon adds the credential header and sends the request, so the value
never reaches you.

```
secret-agent http --secret github --reason "Find the pull request that broke the build" \
  https://api.github.com/repos/acme/api/pulls
```

- Body: `--json '{…}'`, `--data STR` or `--data-file PATH` (these make it a POST). Method: `-X PUT`.
  More headers: `-H 'Accept: …'`. Status line: `-i`. Exit 22 on an HTTP error: `--fail`.
- Don't send the credential header yourself, and never put a secret in the URL or the body.
- Only https, and only the hosts in the policy. Redirects are not followed: with `-i` you see
  `location`. Responses are text, so use `run` to download a binary file.

**A command that needs the value: `run`.** It gets the value as `$NAME`, in capitals, with every
other character as `_` (`db.password` is `$DB_PASSWORD`). Use single quotes, so that your own shell
does not expand it.

```
secret-agent run --need db.password --reason "Run migration 042 on staging" -- \
  sh -c 'PGPASSWORD="$DB_PASSWORD" psql -h db.internal -U app app -f migrations/042.sql'
```

**A login and its one-time password: `run`.** A login gives `$NAME_USERNAME`, `$NAME_PASSWORD` and,
if it has one, `$NAME_URL`. A one-time password gives `$NAME_CODE`: one fresh code, never what makes
the codes.

```
secret-agent run --need shop.login,shop.otp --reason "Export this week's orders" -- node export-orders.mjs
```

- Let the script read the variables and fill the form, such as with Playwright. Send a password only
  to the site in `$NAME_URL`.
- The code is made when the command starts and is valid for about 30 seconds. Sign in first and do the
  slow work after. Many sites take a code once only: wait 30 seconds before you run it again.

**An SSH key: `run`.** ssh, git, scp and rsync sign in with it. The key itself stays in the daemon.

```
secret-agent run --need deploy.key --reason "Push the release tag" -- git push origin v1.2.0
secret-agent run --need deploy.key --reason "Restart the app" -- \
  sh -c 'ssh -o IdentitiesOnly=yes -i "$DEPLOY_KEY_IDENTITY" "$DEPLOY_KEY_USERNAME@$DEPLOY_KEY_HOST" sudo systemctl restart app'
```

`$NAME_HOST`, `$NAME_PORT` and `$NAME_USERNAME` exist only if the item has them: check `show`. The
key cannot sign git commits.

**A secret file: `run`.** `$NAME_FILE` is a path that can be read once and is never on disk. If the
tool reads it twice or needs a normal file, add `--temp-files`: a private copy, deleted when the
command ends.

```
secret-agent run --need gcp.sa --temp-files --reason "Deploy to Cloud Run" -- \
  sh -c 'CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE="$GCP_SA_FILE" gcloud run deploy api --source .'
```

## Ask the phone as few times as you can

Every approval interrupts a person. Without `--minutes` an approval is for one use. With it, you get
a lease that later calls use without asking, until it ends. A lease covers exactly:

- one secret, in this agent session, and
- for `http`, one host: any path and method on it. For `run`, one command line, word for word.

So:

- Several API calls to one host: put `--minutes 15` on the first one. Ask for the time the task
  needs, up to the secret's longest lease. The user can choose less.
- Several commands with one secret: put the steps in one script and run that once. Changing one
  character of the command asks again. The user reads the command on the phone, so say in the
  reason what a script does, and don't change the script after they approve it.
- Several secrets in one command: `--need A,B`. Each secret is its own approval, one after another,
  so name only what the command needs.
- End a lease you no longer need: `secret-agent revoke NAME`.
- The user can also turn keys on ahead of time on the phone. `secret-agent status` shows those as
  `any agent`. Call as usual: it returns without asking. Don't revoke them, the user set them for
  every agent on this computer, and use them only for what the user asked you to do.

A session is found from the agent process (Claude Code, Codex, Cursor, Aider, Gemini, OpenCode,
Goose). If `secret-agent status` shows your leases under `shell:…`, the next call from a new shell
asks again. Then set `SECRET_AGENT_SESSION` to the same value on every call: a name and the process
ID of your agent, such as `my-agent:4242`. The lease ends when that process does.

## Wait for the answer

A request waits up to 5 minutes for the user, and each secret in `--need` has its own 5 minutes. Give
the tool call a timeout of at least 330 seconds per secret, or run it in the background. Tell the
user to look at their phone. Don't start the same request again while one is waiting.

The `--reason` is what they decide on. Write one line for a person, in their language: what you are
doing and why. The phone already shows the secret, the host or command, and the computer.

| Exit | Meaning | What to do |
| --- | --- | --- |
| 77 | The user refused, or the policy does not allow this use | Stop. Say which it was (the message tells you) and ask the user. |
| 75 | Nobody answered in 5 minutes | Tell the user. Ask again only when they are ready. |
| 66 | No secret with that name | Run `ls`. Then see "Store a secret". |
| 69 | The hub, or the host you called, cannot be reached | Tell the user. |
| 78 | This computer is not paired | See [references/setup.md](references/setup.md). |
| 22 | HTTP error, with `--fail` | Read the response. |

`run` otherwise exits with the command's own code.

## Store a secret

A value the user has: don't let it pass through the chat. Tell them the exact name to use, and let
them choose:

- On the phone: **Key inventory → Enter a new key**. It takes API keys, logins, one-time passwords
  (from the site's QR code) and files.
- In their own terminal (not through you). The value is not shown or kept in the shell history:
  ```
  printf 'Value: '; read -rs V; echo; printf %s "$V" | secret-agent add stripe.prod --hosts api.stripe.com; unset V
  ```

A value that you create: pipe it straight in and never print it.

```
openssl rand -hex 32 | secret-agent add webhook.secret --modes run
secret-agent add deploy.key --type ssh --host example.com --username git < ~/.ssh/deploy_key
secret-agent add gcp.sa --type file --filename sa.json < sa.json
openssl rand -base64 24 | secret-agent add shop.login --type login --username me@example.com --url https://shop.example
```

`--type totp` takes a setup key or an `otpauth://` address on standard input. The phone shows its
current code, for the user to finish the setup on the site.

- It is stored only when the user confirms it on the phone. You can use it right away: the phone then
  shows the key and its first use together, and one approval does both.
- Without `--modes` an API key works with `http` only. Use `--modes run` for a command, or
  `--modes http,run`. Limit `--hosts` to what the key is for.
- A header other than `Authorization: Bearer {}`: `--header 'X-Api-Key: {}'`.
- An existing name is replaced, and the phone says so. Check `ls` first.
- After a key file is stored, suggest that the user deletes the original. Don't delete it yourself.

## Never

- Ask the user to paste a secret into the chat.
- Look for the value somewhere else (`.env`, `~/.aws/credentials`, the keychain, shell history)
  because a request was refused, timed out or takes long.
- Print a value, or write it to a file, a log, a commit or a command line: no `echo`, `env`, `set -x`
  or `curl -v` inside `run`. Masking in the output is a safety net. It does not catch a value that
  was encoded or split, or the short lines and single fields of a file.
- Give a secret to a command that saves it for later, such as `docker login`, `aws configure` or
  `gcloud auth activate-service-account`.
- Read or change anything in `~/.secret-agent`, or approve a request yourself on the phone app, the
  web app or the Mac app.

If a value does reach your output or context, say so and suggest that the user replaces it.
