# secret-agent hub on Cloudflare

The same hub as `hub/` (same protocol, same clients), as a Worker with one Durable Object per vault (SQLite storage). It also serves the phone app at `/app/`, the website (`site/`) at `/`, and the command line installer at `/install.sh` with the builds it downloads at `/dl/`.

```
pnpm install            # or use a global wrangler
pnpm run downloads      # build the CLI for /dl/ (on a Mac, with rustup and Docker; clean tree)
pnpm dev                # local, at http://127.0.0.1:8787
wrangler login
pnpm run deploy         # https://secret-agent-hub.<your-subdomain>.workers.dev (plain `pnpm deploy` is a pnpm command)
```

`pnpm run deploy` stops if `downloads/` is missing, so that `install.sh` never points at builds that are not there. To deploy a copy without them, run `pnpm build && pnpm exec wrangler deploy`.

Check a hub with the project's end-to-end test (from the repository root, after `cargo build`):

```
HUB_URL=http://127.0.0.1:8787 node pwa/test/e2e.mjs
```

## What it holds and what it limits

It holds ciphertext, device public keys, secret names with their policy, and the event log. It cannot open a secret, forge a lease or redirect one: clients check the phone's signature and pinned keys themselves.

| Limit | Value |
| --- | --- |
| New vaults per address | 100 an hour |
| Vaults per account | 5 |
| Sign-up codes | 5 an hour to one email, 30 an hour from one address |
| Requests per device | 600 a minute |
| Computers waiting to join a vault | 5 |
| Requests waiting on the phone | 20 |
| Keys waiting on the phone | 20 |
| Secrets in a vault | 500 |
| Request body | 256 KB |
| Events kept per vault | 5,000 |

## Accounts

With `REQUIRE_ACCOUNT=1` a new vault needs an account: an email address its owner proves with a six-digit code. There is no password, and the account holds no key: it only counts vaults (5 an account). Restoring a vault needs its recovery code, not the account.

The phone deletes its vault with `POST /v1/vault/delete` (Phone settings → Delete this vault). The vault's object is erased (`deleteAll`), the directory forgets its recovery verifier, and an account goes with its last vault: its email address and any open code are deleted.

To turn it on, give the Worker a way to send mail, then set the variable:

```
wrangler secret put RESEND_API_KEY        # Resend, or
wrangler secret put CF_EMAIL_TOKEN        # Cloudflare email sending: an API token, plus
wrangler secret put CF_ACCOUNT_ID         # the account that owns the sending domain
# wrangler.jsonc:  "vars": { "REQUIRE_ACCOUNT": "1", "EMAIL_FROM": "secret-agent <no-reply@your-domain>" }
```

A code lasts 10 minutes and five wrong tries; five codes an hour go to one address. Only a hash of the code is stored. The email address itself is stored, with the ids of its vaults.

Test it locally: `wrangler dev --port 18871 --var REQUIRE_ACCOUNT:1 --var DEV_SHOW_CODES:1`, then `HUB_URL=http://127.0.0.1:18871 node pwa/test/accounts.mjs`. `DEV_SHOW_CODES` hands the code back instead of mailing it: never set it on a real hub.

Not done yet: push notifications, encrypted secret names, billing, deleting an account without its phone (by email code).

License: AGPL-3.0, like `hub/`.
