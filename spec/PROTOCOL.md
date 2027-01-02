# secret-agent protocol, v1 (draft)

The reference implementation is `core/`. Where this text and the code differ, that is a bug in one of them.

The [local ML-KEM delivery experiment](PQ-DELIVERY.md) uses a separate invite and signed message format. Existing invites and QR pairing keep the v1 protocol below.

## Encodings

- Binary values are base64url without padding.
- Canonical JSON: object keys sorted by code point, no whitespace. Signed and bound values use these exact bytes.
- Times are Unix seconds.

## Primitives

| Use | Algorithm |
| --- | --- |
| Seal to a public key | HPKE base mode (RFC 9180): DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM |
| Seal under a symmetric key | AES-256-GCM, random 96-bit nonce |
| Sign | ECDSA P-256 over SHA-256, signature `r‖s` |
| Derive | HKDF-SHA256, empty salt |

Public keys are uncompressed SEC1 points. Every key is P-256 so that it can live in a Secure Enclave, StrongBox or TPM.

A value sealed to a public key is `{"enc", "ct"}`. A value sealed under a symmetric key is `{"nonce", "ct"}`.

## Keys

| Key | Lives | Wrapped as |
| --- | --- | --- |
| Phone key | Phone hardware, never exported, biometric per use | not wrapped |
| User master key (UMK), 32 bytes | Phone memory, for one approval | HPKE to each phone key, info `secret-agent/umk/v1`; AES-GCM under the recovery KEK, AAD `secret-agent/umk/v1` |
| Vault key (CK), 32 bytes | Phone memory, for one approval | Owner: AES-GCM under UMK, AAD `secret-agent/ck/v1\n<vault id>`. Member: HPKE to the member's key, info the same string |
| Device key | Computer (Secure Enclave, TPM, or a 0600 file of the daemon's account) | not wrapped |

A secret is AES-GCM under CK with AAD `secret-agent/secret/v1\n<canonical metadata JSON>`. The metadata carries the name, type and policy, so stored policy cannot be changed without the vault key.

### Typed secrets

A plain value has no `type` in its metadata. A typed secret adds two entries, both visible to the hub:

| `type` | `fields` (strings; `host`, `port` and `username` are optional) | Value | `modes` |
| --- | --- | --- | --- |
| `ssh` | `public_key`, `host`, `port`, `username` | An OpenSSH private key without a passphrase | `["ssh"]` |
| `file` | `filename` | The file's bytes | `["run"]` |
| `login` | `username`, `url` (optional) | The password, one line of UTF-8 text | `["run"]` |
| `totp` | `username` (optional) | An `otpauth://totp/` address, or a base32 setup key alone | `["otp"]` |

- The value is at most 64 KiB. `hosts` is empty for every type.
- The type decides the mode. A phone refuses any other mode for a typed secret.
- The phone derives `public_key` from the private key when it stores the secret. It never takes it from the computer.
- A `url` is stored without its query and fragment, because the hub sees the fields and those parts can carry a token. One with a user name or password in it is refused.
- A `totp` value follows RFC 6238: SHA1 (the default), SHA256 or SHA512, 6 to 8 digits, a period of 10 to 300 seconds, and a key of 8 to 128 bytes. Counter-based codes are refused. Cases are in `core/tests/data/otp.json`.
- A phone refuses a `host` or `username` that starts with `-`, and a `filename` with a path in it, because an agent puts them in commands.

## Recovery code

32 random bytes, shown once as RFC 4648 base32 in 13 dash-separated groups of four. The KEK is `HKDF(code, info = "secret-agent/kek/recovery/v1")`. The code is entered only in a phone app.

## Lease and delivery

A lease is what a phone approved:

```json
{"computer_id":"…","expires_at":0,"issued_at":0,"lease_id":"…","max_uses":null,
 "header":"Authorization: Bearer {}","mode":"http|ssh|otp|fill|run","secret_id":"…","session_id":"…",
 "target":"…","vault_id":"…"}
```

For a typed secret the lease also has `item`: `{"type", "fields"}`, copied by the phone from the metadata it authenticated. A plain value's lease has no `item`, so its bytes are the same as before typed secrets existed. A daemon takes the type and fields from the signed lease only, never from the hub.

`target` is the host for `http`, and the command line for `run`, `ssh` and `otp`. The `host` of an SSH key is a note: neither the phone nor the daemon can enforce where a command connects.

A delivery is `{"lease", "sealed", "signature"}`:

- `sealed` = HPKE to the computer's device key, info `secret-agent/delivery/v1\n<canonical lease>`, plaintext the secret's value.
- `signature` = the approver's signature over `info ‖ "\n" ‖ SHA-256(sealed.enc ‖ "." ‖ sealed.ct)`.

The computer's daemon, before using a delivery:

1. verifies the signature with the approver key it pinned at enrollment;
2. checks `computer_id` is its own;
3. checks `issued_at ≤ now + 60` and `now < expires_at`;
4. opens `sealed` with its device key.

It then holds the value in memory only, counts uses against `max_uses`, allows only the lease's `mode` and `target`, and wipes the value at `expires_at`, on revocation, or when the agent session ends. It does this without asking the hub.

For `otp` the daemon hands the command one code and never the value that makes it. It makes the code after every secret of the command is approved, and waits for the next code when the current one has less than 5 seconds left.

For `ssh` the daemon never hands out the value. It opens an ssh-agent socket (0600, in its own directory) for the one approved command, which:

- lists the leased public keys, and signs only an SSH user authentication request (`publickey` or `publickey-hostbound-v00@openssh.com`) for one of them;
- signs with RSA only as `rsa-sha2-256` or `rsa-sha2-512`;
- refuses everything else, including `SSHSIG` data and adding or removing keys;
- closes when the command's connection to the daemon closes. A key leaves it when its lease expires or is revoked. A lease for one use lasts at most 300 seconds.

## Access opened ahead

A phone can open a stored key to one computer before anything asks for it. The delivery is the one above, with these differences in its lease:

- `ahead` is `true`, and `target` and `session_id` are empty. Other leases leave `ahead` out, so their bytes do not change, and a daemon that does not know the field rejects the signature.
- In `http` mode `hosts` is the policy's host list, as the phone authenticated it. An empty list means any host. A missing list allows none.
- `max_uses` is null. The phone's owner picks the time, at most 8 hours. `max_lease_secs` limits what a request can be given and does not shorten it.

Such a lease covers every agent session on that computer: in `http` mode any request to one of its `hosts`, in `run`, `ssh` and `otp` mode any command. A key with more than one mode gets one lease for each.

The phone sends each delivery with `POST /v1/access {delivery}`. The hub stores it, records `access_opened`, and returns the computer's own ones from `GET /v1/access` until they expire. It drops them on a matching revocation, when the key or the computer is removed, and when the vault is recovered or deleted. The daemon fetches them when it starts, when it hears `access_opened`, and before it asks the phone. It accepts only a lease with `ahead` set, signed by the phone it pinned. A Mac with local approval cannot open access ahead.

Revocation relies on the hub, as for any lease, with one addition: a hub that kept a revoked delivery could hand it out again until it expires. The daemon does not take back access that was ended on that computer while it runs.

## Requests to a hub

Every request carries `x-sa-device`, `x-sa-time` and `x-sa-sig`, the device's signature over
`"secret-agent/request/v1\n" ‖ method ‖ "\n" ‖ path-with-query ‖ "\n" ‖ time ‖ "\n" ‖ base64url(SHA-256(body))`.
A hub refuses a timestamp more than 120 seconds from its clock. The endpoints are in `hub/src/main.rs`.

A computer pins the phone's keys from the invite, which reaches it from the phone and not from the hub. A phone pins a computer's keys when the user approves it after comparing fingerprints. Neither takes a key from the hub afterwards.

A key sent from a computer for storage is HPKE-sealed to the phone's key with info `secret-agent/deposit/v1\n<name>`.

A computer may request a use of a key that it sent and that is not stored yet. The hub accepts the request when that computer has a waiting deposit with that name. The phone pairs the two by computer and name, checks the request against the policy being saved, and only then stores the key and signs the lease. The lease and its delivery are the same as for a stored key.

## Pairing a computer by scan

The computer makes its signing and encryption keys and a 16-byte random `code`, and shows

    "sa2." + b64u(json {hub, name, sign_pub, enc_pub, code})

as a QR code (and as text, for pasting). It then polls `GET /v1/pair/{rid}` on that hub, unsigned, where `rid = b64u(sha256("secret-agent/pair/v1\n" + code))`. The hub never sees `code`.

The phone reads the code, refuses it if `hub` is not its own hub, and asks its user to confirm. Then it:

1. registers the computer with `POST /v1/devices {name, sign_pub, enc_pub}` (phone only; the device is active at once),
2. pins those keys, exactly as scanned,
3. seals `json {code, device_id, phone_name, phone_sign_pub, phone_enc_pub}` to `enc_pub` with HPKE, info `secret-agent/pair/v1`, and posts it with `POST /v1/pair/{rid} {sealed}`.

The hub hands the sealed reply out once and drops it after 10 minutes. The computer opens it, checks that `code` is the one it showed, and pins the phone's keys from it.

What this relies on: the QR code travels from the computer's screen to the phone's camera, so the phone has the computer's real keys without a fingerprint comparison. The reply proves only that its sender saw the code. Someone else who photographs the screen could pair that computer to their own vault first; the computer prints which phone it paired with, and it would then hold none of the user's keys. The older invite flow (`sa1.`, `POST /v1/join`, fingerprint comparison, `POST /v1/devices/{id}/approve`) remains for phones without a camera.

## Optional approval on a paired Mac

An active, admitted computer has no approval rights by default. This extension is opt-in for v1. The Mac app creates separate P-256 signing and agreement keys in the Secure Enclave with private-key usage and user presence. It stores only the hardware-wrapped key representations and public keys. A fresh macOS authentication context gates each decision.

1. The Mac displays `sa-mac1.` followed by base64url JSON containing `computer` (the paired ID), `sign_pub` and `enc_pub` (the new approval keys). The phone checks its local pairing records and the current roster and asks the owner to compare the approval fingerprint.
2. The scope contains those three fields plus `vault` (the vault label) and `recipient` (the daemon encryption key pinned by the phone). The phone seals CK to `enc_pub` with HPKE info `secret-agent/mac-key/v1\n` followed by canonical JSON of the scope. The grant is the scope with that `sealed` field added. The paired phone signs `secret-agent/mac-grant/v1\n` followed by canonical JSON of the grant. No phone private key, recovery key or UMK is delegated.
3. Only the phone can send `POST /v1/devices/{id}/mac-approval` with `certificate: {grant, signature}` and the device’s previous `mac_version` as `previous` (initially null). The hub sets a new version on each change. Sending a null certificate revokes the grant. Roster entries expose only its presence. The enrolled Mac can retrieve its own certificate via `GET /v1/me`.
4. A v1 daemon generates a fresh 96-bit hex `mac_nonce` for each request. For its own pending request only, the trusted Mac may fetch the encrypted key record and certificate via `GET /v1/requests/{id}/mac-key`. The daemon checks the phone signature, computer ID and recipient. The app checks the scoped wrap, key identity, authenticated metadata, mode, host and duration against the local review.
5. The Mac sends `POST /v1/requests/{id}/mac-decision` with the same body format as a phone decision. Only this route uses the separate Mac signing key for request authentication. Only the original requester can use it. The daemon checks the current phone certificate again, verifies the signed delivery with that Mac signer and checks the usual lease scope plus vault label, `lease_id == mac_nonce`, one use, and a duration of at most 60 seconds. It consumes the approval directly for that call. Phone deliveries still require the original phone signer.

A trusted Mac can open CK after user authentication. macOS and the local app are now part of the trust boundary. The pairing ceremony relies on a trusted display and user verification, without remote attestation. Revocation relies on an up-to-date hub and cannot recall archived ciphertext or rotate CK. The hub already knows policy metadata and the CLI can still list it.

## Deleting a vault

The phone sends `POST /v1/vault/delete {vault_id}` (phone only). The body names the vault, so a call meant for another vault cannot erase this one. The hub:

1. records `lease_revoked {all: true}`, so a computer following the events ends its leases;
2. erases every document and event of the vault, and forgets its recovery verifier (a recovery code no longer matches);
3. answers `401 unknown device` to every later call from the vault's devices, including a long poll that was waiting.

A daemon whose hub answers 401 to its event stream ends every lease it holds. The phone then forgets its device keys and state. A hosted hub with accounts also deletes an account with its last vault.

## Not yet specified

 directory key for encrypted names, team membership chain, two-person approval, phone liveness, push relay, app attestation.
