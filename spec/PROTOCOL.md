# secret-agent protocol, v1 (draft)

The reference implementation is `core/`. Where this text and the code differ, that is a bug in one of them.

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

## Recovery code

32 random bytes, shown once as RFC 4648 base32 in 13 dash-separated groups of four. The KEK is `HKDF(code, info = "secret-agent/kek/recovery/v1")`. The code is entered only in a phone app.

## Lease and delivery

A lease is what a phone approved:

```json
{"computer_id":"…","expires_at":0,"issued_at":0,"lease_id":"…","max_uses":null,
 "header":"Authorization: Bearer {}","mode":"http|ssh|fill|run","secret_id":"…","session_id":"…",
 "target":"…","vault_id":"…"}
```

A delivery is `{"lease", "sealed", "signature"}`:

- `sealed` = HPKE to the computer's device key, info `secret-agent/delivery/v1\n<canonical lease>`, plaintext the secret's value.
- `signature` = the approver's signature over `info ‖ "\n" ‖ SHA-256(sealed.enc ‖ "." ‖ sealed.ct)`.

The computer's daemon, before using a delivery:

1. verifies the signature with the approver key it pinned at enrollment;
2. checks `computer_id` is its own;
3. checks `issued_at ≤ now + 60` and `now < expires_at`;
4. opens `sealed` with its device key.

It then holds the value in memory only, counts uses against `max_uses`, allows only the lease's `mode` and `target`, and wipes the value at `expires_at`, on revocation, or when the agent session ends. It does this without asking the hub.

## Requests to a hub

Every request carries `x-sa-device`, `x-sa-time` and `x-sa-sig`, the device's signature over
`"secret-agent/request/v1\n" ‖ method ‖ "\n" ‖ path-with-query ‖ "\n" ‖ time ‖ "\n" ‖ base64url(SHA-256(body))`.
A hub refuses a timestamp more than 120 seconds from its clock. The endpoints are in `hub/src/main.rs`.

A computer pins the phone's keys from the invite, which reaches it from the phone and not from the hub. A phone pins a computer's keys when the user approves it after comparing fingerprints. Neither takes a key from the hub afterwards.

A key sent from a computer for storage is HPKE-sealed to the phone's key with info `secret-agent/deposit/v1\n<name>`.

## Not yet specified

 directory key for encrypted names, team membership chain, two-person approval, phone liveness, push relay, app attestation.
