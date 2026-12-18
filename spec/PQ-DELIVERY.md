# Local ML-KEM delivery experiment

The first change is the envelope that carries one approved value from phone to daemon. An ephemeral key fits in a lease request, leaving device key storage, the QR code and stored ciphertext unchanged. The prototype requires both the computer's pinned P-256 encryption key pair and a fresh ML-KEM-768 exchange to open that envelope.

**Use disposable local state and synthetic values only.** The experiment covers confidentiality of a recorded delivery. A recorded v1 phone wrap of the user master key (UMK), together with vault data, is still a classical path to the same value. Pairing replies, deposits from computer to phone and all signatures also remain classical. This design makes no claim of post-quantum security for the vault as a whole.

## Reproduce

From the repository root, use Rust stable and Node 22 or newer.

```sh
cargo test --workspace --locked
cargo test --workspace --locked --features pq-delivery
cargo build --workspace --locked --features pq-delivery
node phone-sim/test/pq-delivery.mjs
node pwa/test/e2e.mjs
node pwa/test/admit.mjs
# On macOS
swift test --package-path apps/ios/SecretAgentKit --scratch-path target/swift-kit
```

The first Node test starts the Rust hub on loopback, generates fresh test keys and a random value, compares fingerprints, and has the daemon authenticate to a local HTTP endpoint. It checks the credential at the endpoint and counts calls. It removes the temporary homes and database on exit. To repeat against the Worker, run the [local hub](../hub-cf/README.md) with `wrangler dev --local --port 18871` after building its assets. In another terminal run `HUB_URL=http://127.0.0.1:18871 node phone-sim/test/pq-delivery.mjs`. Use a fresh local storage directory without accounts or production bindings.

## Enrollment and compatibility

The default build omits ML-KEM. Even in a feature build, existing homes, `sa1.` invites and `sa2.` scan pairing keep v1. To test manually, set fresh `SECRET_AGENT_PHONE_HOME` and `SECRET_AGENT_HOME` directories. Create a separate vault with `secret-agent-phone init --pq-delivery --hub http://127.0.0.1:PORT`. Transfer the resulting `sa-pq1.` invite directly to `secret-agent join`, compare the two fingerprints, and approve the device. Only this local invite path enables the prototype.

The invite uses the v1 payload with a distinct prefix. The phone chooses the profile when creating the vault and the daemon takes it from the trusted invite. Both persist `delivery_profile` locally. The choice is mandatory for that enrollment. A hub cannot select another suite. A build from this revision without the feature rejects the new prefix and tagged state. Keep old binaries away from experimental homes because they may ignore extra fields. To switch back, discard the test homes and use a v1 enrollment.

| Phone | Daemon | Local result |
| --- | --- | --- |
| PQ simulator | PQ | Approved HTTP call received the expected value once. A subsequent denial returned 77 without a call. |
| PQ simulator | v1 | Missing offer refused, no HTTP call. |
| v1 simulator from this revision | PQ | Unexpected offer refused, no HTTP call. |
| v1 simulator | v1 | Delivery worked. |
| Existing PWA protocol code and Swift SecretAgentKit | Feature build with v1 enrollment | Existing v1 interop tests passed on the Rust hub. |

The first four cases passed against both the Rust hub and a local Cloudflare Worker. The mismatch tests deliberately change the invite prefix before enrollment. A separately tested valid, signed v1 response cannot satisfy a PQ request. Rust tests use fixed times for offer and lease expiry, including the exact boundary, and cover key substitution, request changes, altered ciphertexts, cross-request replay and use limits.

## Responsibilities

| Component | Key establishment and encryption | Device and message authentication |
| --- | --- | --- |
| Phone (PWA, iOS or simulator) | v1 uses P-256 HPKE to open the UMK, AES-GCM to unwrap the vault key and open a value with its policy, then HPKE to the computer. Only the simulator adds ML-KEM encapsulation here. | Pins the computer's signing and encryption keys after fingerprint comparison or scan. Checks policy and signs the lease and ciphertext. The PQ simulator also verifies an end-to-end offer signature before opening the vault. |
| Computer daemon | Holds its P-256 key, creates a one-request ML-KEM key pair in memory and opens the approved value. Enforces session, mode, target, expiry, maximum uses and revocation locally. | Pins phone keys from the trusted invite or verified scan reply. Signs hub requests and the PQ offer. Verifies the phone's delivery signature against the pending request. |
| Rust hub (`hub/src/main.rs`) | Stores wraps and encrypted values in SQLite. Copies the request and relays the opaque delivery. Reads up to 1 MiB per request. | Verifies P-256 HTTP signatures and timestamps, enforces roles, optional host admission and pending status. |
| Worker (`hub-cf/src/index.js`) | Preserves extra request fields and the delivery in a per-vault Durable Object. Body limit is 256 KiB. | Verifies the same request format via Web Crypto. Account checks and push are separate from lease approval. |

Both hubs see public keys, policy, request metadata and lease summaries. Their HTTP authentication ends at the hub. Neither needs ML-KEM code or a schema change. For post-quantum authentication, separately version and pin signing keys at enrollment, bind capabilities and keys into the scan or fingerprint, and update device registration, signed HTTP verification at both hubs, offer and lease signatures, recovery and key rotation together. Until then an active adversary able to forge ECDSA is outside the experiment's threat model.

## Wire format

Use [v1](PROTOCOL.md) canonical JSON, UTF-8, unpadded base64url and Unix seconds. The only accepted suite is `mlkem768-hpke-psk-p256-sha256-aes256gcm`.

1. The daemon creates a fresh ML-KEM-768 key pair for each new request. It adds `pq = {suite, ek, expires_at, signature}` to `POST /v1/requests`. The deadline is the daemon's five-minute wait. The signed bytes are `"secret-agent/offer/pq1\n" || canonical_json(fields)`. The fields are `suite, ek, expires_at, computer, secret_id, mode, target, reason, session, secs, once`. Hub-assigned request IDs and status stay outside the signature. Both endpoints compute `offer_id = b64u(SHA-256(signed bytes))`.
2. Denial sends `approve: false` with no delivery. Approval requires the pinned signing key, exact suite, live offer and validated encapsulation key. On approval the phone encapsulates to `ek`, obtaining `kem_ct` and a 32-byte shared key. It uses the shared key as the PSK and the encoded `kem_ct` string as the PSK ID in [RFC 9180 §5.1.2](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.2). The HPKE recipient is still the pinned computer key. The algorithms remain DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM with empty AAD.
3. HPKE info is `"secret-agent/delivery/pq1\n" || canonical_json([suite, offer_id, kem_ct, lease])`. The phone signs `info || "\n" || canonical_json(sealed)` using ECDSA P-256/SHA-256. The hub relays `{suite, lease, kem_ct, sealed: {enc, ct}, signature}`.
4. The daemon uses its own offer ID. It checks request scope, suite, deadline, signature, computer and lease times before decapsulation and authenticated decryption. A pending key is consumed on open or dropped on denial, timeout or failure. The ML-KEM implementation zeroizes the private key on drop and the code wraps shared keys in `Zeroizing`. An opened lease follows v1 enforcement and can outlive the offer.

## Standards and runtime checks

[NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) specifies the KEM. [Sections 7–8 and Table 3](https://doi.org/10.6028/NIST.FIPS.203) give the input checks and sizes. ML-KEM-768 is the middle parameter set (category 3). Its encapsulation key is 1,184 bytes, expanded decapsulation key 2,400 bytes, ciphertext 1,088 bytes and shared key 32 bytes. Only the public key and ciphertext cross the hub (1,579 and 1,451 base64url characters respectively). Large existing values must still fit the hub limit with the extra envelope overhead.

The [RustCrypto ml-kem 0.3.8](https://docs.rs/ml-kem/0.3.8/ml_kem/) dependency uses system randomness and checked public-key import (length and modulus). The daemon constructs the private key locally and requires a fixed-length ciphertext. Authenticated decryption must succeed even after implicit rejection by the KEM. The crate reports no independent audit. Combining this KEM with HPKE PSK mode is an experimental application protocol. FIPS 203 covers neither this combination nor validation of the implementation.

Local probes on macOS 27 with Rust 1.96 found the following limits.

- Apple [CryptoKit MLKEM768](https://developer.apple.com/documentation/cryptokit/mlkem768) encapsulated to a Rust key and Rust recovered the same shared key. The installed SDK gates this API at iOS 26 and macOS 26. SecretAgentKit targets iOS 17 and macOS 14. Gate a future path by availability or provide a reviewed alternative for older devices.
- Chrome 159 passed a local Web Crypto ML-KEM-768 round trip. Node 24.18's experimental Web Crypto encapsulation interoperated with Rust. Node 24.6 lacked `subtle.encapsulateBits`. The [modern Web Crypto algorithms](https://wicg.github.io/webcrypto-modern-algos/) are a draft. Probe support on each target browser and refuse unsupported PQ enrollment.
- These probes cover the KEM alone. The PWA and Swift app implement HPKE base mode today. Both still need the PSK key schedule, signed offer verification, profile pinning, cross-language delivery tests and real-device testing. No production hub or physical phone was used.
