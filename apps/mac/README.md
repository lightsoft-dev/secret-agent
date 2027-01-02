# Secret Agent for Mac

A menu bar app around the `secret-agent` daemon. It shows live leases with their time left and requests waiting for the phone, ends leases, joins this Mac to a vault, and seals a new key for the phone. The phone can also grant this Mac permission to approve a single use at a time.

The app bundles the `secret-agent` binary (daemon, CLI, MCP server) at `Secret Agent.app/Contents/MacOS/secret-agent`.

```
./build.sh                                   # local testing, produces a -local.dmg
SIGN_IDENTITY="Developer ID Application: … (TEAMID)" NOTARY_PROFILE=name ./build.sh --distribution
"dist/Secret Agent.app/Contents/MacOS/Secret Agent" --snapshot out.png [--dark]      # draw the popover to a PNG
```

Needs macOS 13 or later. The build is for the architecture of the Mac it runs on.

For GitHub downloads, use `--distribution` with a Developer ID Application identity and an existing `notarytool` Keychain profile for the same team. A local build can pass `codesign --verify` and still be blocked after download. Keep `-local.dmg` files off the release page.

The build signs the helper and app, then staples a ticket to the app so it can be checked independently of the disk image. If Apple has no ticket for that build, the script submits a temporary ZIP of the app for notarization. It then packages the app in a signed DMG, submits the DMG to Apple and staples its own ticket. Both tickets and Gatekeeper assessments must pass before the DMG moves to `dist/`.

Edit `design/icon/app-icon.svg` and run `design/icon/build.sh` to change the icon on every platform. The build uses `sips` and `iconutil` to package standard and Retina sizes into `Contents/Resources/AppIcon.icns` before signing. The key in the menu bar still shows request and lease status.

## Pair this Mac

Click the key in the menu bar. Check the name your phone will see, then select **Show pairing code**. On your phone, open **Device roster → Scan a computer’s code** and scan the Mac screen directly. The timer runs for ten minutes even if you close the menu. After expiry, **Show new code** starts a new attempt with the same Mac name and hub. **Stop showing code** cancels the current attempt.

For a different server, open **More pairing options → Self-hosted hub** before showing the code. If your phone gave you an invite, choose **Use a typed invite → Request pairing** instead. Compare every fingerprint group on both devices before approving.

## Open the vault on a Mac

Use **Open vault → Unlock vault** after pairing. macOS authenticates you and the app fetches names, hosts, allowed modes and maximum durations. Search by name or host. The window locks after two minutes, on close, on system lock, on sleep or when enrollment is lost. **Lock now** clears the inventory immediately. Existing leases have their own lifetime.

This is a display lock. The paired daemon and `secret-agent ls` still have access to names and policies. Neither inventory shows secret values.

Pending requests appear in orange. **In use** marks keys with active leases on this Mac. **Active access** shows the target, session, usage and remaining time. **End access** ends all leases for that key. **End all** ends every lease on the Mac. Open **Tools** in the menu bar to send a key to your phone or copy the MCP setup command.

### Let this Mac approve its own requests

Phone approval remains the default. Optional local approval requires an updated hub, daemon, phone app (native or web) and a Mac with a Secure Enclave. Restart the bundled daemon after updating if an old version is still running. Both devices need to reach the same hub during setup.

1. In the unlocked vault, select **Set up Mac approval**. Authenticate with macOS.
2. On the phone that already owns the vault, open **Device roster → Scan a computer’s code**. Scan the code directly from the trusted Mac app. Check the computer name and every fingerprint group, then choose **Allow Mac approval**.
3. With the phone offline, make a request on that Mac. In the vault window choose **Review**. Check the key, actual host or command, and session separately from **Agent’s words**, which is supplied by the requester. Choose **Allow once** or **Deny**. Each decision asks macOS to authenticate you again. The hub must still be reachable. Longer approvals and requests marked **Review on your phone** require the phone.
4. To return to phone-only approvals, select **Turn off Mac approval** in the phone’s device roster. Pairing stays intact. Remove the computer if it should also lose ordinary access.

**Trust boundary.** Enabling approval gives that Mac a user-presence-protected copy of the vault content key, including access to future keys encrypted under it. Only enable this on a Mac you trust. The phone cannot attest the application or hardware behind a QR code. Never accept a code sent to you by a person or an agent. Revocation stops new grants and decisions on the hub. It cannot erase previously copied material. Rotate affected secrets if a trusted Mac is compromised.

### Test before release

Download the DMG in a browser, open it and copy **Secret Agent.app** to a fresh folder. Check for the jade ring and keyhole in Finder. Run the following checks from that folder. Gatekeeper should accept the app and report `Notarized Developer ID`.

```sh
xcrun stapler validate "Secret Agent.app"
codesign --verify --deep --strict "Secret Agent.app"
spctl --assess --type execute --verbose=2 "Secret Agent.app"
syspolicy_check distribution "Secret Agent.app"  # macOS 14 and later
```

Launch the copy from Finder in a disposable macOS account or with a test vault. A separate app folder alone does not isolate vault state.

Before sharing the DMG, check both executables in `Contents/MacOS` for local account and build paths. Rust diagnostics can include Cargo registry paths and Swift debug symbols can include the checkout path. The build remaps the former and strips the latter from the packaged copy.

Run `cargo build` at the repository root, then `swift test --package-path apps/ios/SecretAgentKit`, `swift test --package-path apps/mac` and `node pwa/test/e2e.mjs`. The tests use disposable vaults, test key pairs and simulated authentication. On a physical Mac, verify Touch ID and password fallback, cancellation, sleep and screen locking, plus a one-use request with the phone offline. Repeat after revocation with a disposable test key.
