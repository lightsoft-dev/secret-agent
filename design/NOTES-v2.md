# Guard post

## Structure

The post has two jobs at a glance. A numbered queue shows how many decisions are waiting and names the next item. Beside it on a wide display, or immediately below it on a phone, the lease register shows who currently has access. A padlock beneath the queue opens while any lease is active. The caption states whether access is open and gives the lease count. Setup shows the closed padlock with “Unregistered.” Screen readers skip the drawing and read the caption. Each lease has its own countdown and horizontal gauge, measured from the approval event to expiry. The register also gives the computer, session, permitted operation, target and use count.

**Review next item** opens the oldest waiting item. The review stays attached to its type and ID as new items arrive. If the record changes or disappears, the review ends. Completing a decision returns to the post. A second item needs a fresh tap. The roster also provides a direct route to pending fingerprint comparisons.

- **Access.** The phone checks the computer’s current keys against its locally paired keys. The review identifies the key, operation, target, session and requested duration. The agent’s reason is a separate quotation headed “Agent’s words.” The grant button states the selected duration. A policy or identity failure leaves only refusal available.
- **Pairing.** The name is explicitly supplied by the computer. A typed invite requires a readable fingerprint derived from the advertised public keys and the operator’s comparison. Scanning or pasting a pairing code instead shows the name and fingerprint for confirmation.
- **Incoming key.** The phone opens the sealed value to compute a comparison hint. The operator can edit the proposed hosts, uses, header and lease ceiling before saving. A matching key name changes the action to replacement.
- **Post controls.** Key inventory, device roster, event journal and phone settings lead to individual screens. Invitations live in the roster. Notification permission and vault protection live in settings. Key deletion, device removal, local key replacement, lease revocation and vault deletion each have a separate confirmation screen.
- **Setup.** Creation and recovery share a phone-name field and an optional hub address. Creation follows the selected hub’s account requirement. A newly created recovery code appears once. Restoring takes over the existing vault and requires computers to pair again.

## Visual tokens

The app icon, a closing ring around a keyhole, is the mark on every surface ([design/icon](icon/NOTES.md)). The Mac app uses the same colour values. The web app, iPhone app and Mac popover share the same padlock on a dark, dotted panel. At rest, the closed lock sits alone with its keyhole visible. An amber key waits beside the closed lock when a decision is due. An open lease lifts the shackle and seats a jade key in the keyhole. If another decision is waiting, an amber dot appears inside the key ring. The queue count, button, caption and gauges convey the state independently of color.

The definitions live in `site/site.css` and the `<style>` block of `pwa/index.html`. Keep the shared values in sync so the phone can still run on its own.

| CSS token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--ground` / `--field` | `#f8faf9` / `#ffffff` | `#0b1414` / `#142221` | Page, panels and writable surfaces |
| `--ink` / `--muted` | `#102220` / `#506360` | `#f0f8f5` / `#adc0bc` | Primary text and supporting detail |
| `--line` / `--edge` | `#d6e0dd` / `#798c88` | `#2d403e` / `#768c88` | Dividers and stronger input boundaries |
| `--action` / `--action-ink` | `#006c51` / `#ffffff` | `#92f1c4` / `#0b3027` | Primary buttons, links and focus |
| `--accent` / `--tint` | `#006c51` / `#e2f4ed` | `#92f1c4` / `#17382e` | Remaining time, selected durations and feedback |
| `--danger` | `#b02c34` | `#ff9c9f` | Refusal, failed checks, destructive actions and errors |
| `--panel` / `--panel-ink` | `#102625` / `#f3fbf8` | Same | Lock panel and one-time record |
| `--terminal` | `#0c1c1d` | Same | Console and command blocks |
| `--panel-dim` / `--metal` | `#b3c9c5` / `#395653` | Same | Secondary panel text, lock face and dot grid |
| `--etch` | `#86a8a1` | Same | Lower edge of the padlock |
| `--signal` | `#92f1c4` | Same | Ring, raised shackle, inserted key and terminal output |
| `--amber` | `#ffd28d` | Same | Waiting key or dot inside the inserted key ring |
| `--indicator` (phone) | `--signal` or `--amber` | Same | Changes to amber when a decision is waiting |

- The local system sans stack (`--sans`) carries headings, controls and 16 px body text. The English hero uses Georgia italic for emphasis. Korean uses the system Hangul face and keeps words together. The tabular monospace stack (`--mono`) starts with ui-monospace, SF Mono and Menlo. It distinguishes identifiers, commands, comparison codes and timers. App headings range from 18 to 42 px. Small labels use 11–12 px.
- Spacing follows a 4 px rhythm. Controls have 12 px corners, panels 16–20 px and dividers 1 px. Primary controls are at least 50 px high, compact targets at least 44 px. Checkboxes use the full label row. Keyboard focus uses a 3 px outline.
- The app switches from one column to two at 800 px for setup and the post. Reviews and forms stay in a single reading column. Time updates once per second without animation. The landing page runs one 14-second CSS loop with a pause control. Reduced motion shows the returned lease and completed response immediately.

## Browser test contract

Wait for a control to be **enabled** before clicking it. Async operations can draw the destination while still refreshing the hub state. Every button below has a stable ID. Angle brackets denote a runtime value. Use `getElementById` for IDs containing key names, which can include dots. Mixed-case labels below give the DOM text. Uppercase captions use CSS text transformation.

| Screen | Button label | Element ID |
| --- | --- | --- |
| Setup | Configure hub address / Hide hub address | `advanced` |
| Setup | Use my recovery code / Start with an empty vault | `setup-switch` |
| Setup | Email me a code / Create this vault / Recover on this phone | `setup-submit` |
| Setup, code sent | Change email or request another code | `reset-email` |
| Recovery record | I saved the code | `finish-recovery` |
| Post, waiting | Review next item | `review-next` |
| Post | Key inventory / Device roster / Event journal / Phone settings | `open-keys` / `open-devices` / `open-log` / `open-settings` |
| Post, open leases | End lease / End all leases | `close-<lease_id>` / `close-all` |
| Review, inventory, roster, journal, settings | Back to post | `back` |
| Access review | One use / 15 min / 1 h / formatted key maximum | `duration-0` / `duration-900` / `duration-3600` / `duration-<max_lease_secs>` |
| Access review | Grant one use / Grant <duration> | `grant` |
| Access review | Refuse access | `refuse-access` |
| Pairing review | Pair this computer / Refuse pairing | `pair` / `refuse-pair` |
| Incoming key | Accept and save key / Replace stored key | `accept-key` |
| Incoming key with a waiting use | Save key and allow … / Replace key and allow … | `accept-and-grant` |
| Incoming key, when a use arrives later | A use of this key is waiting. Review it here | `add-use` |
| Incoming key | Discard incoming key | `discard-key` |
| Inventory | Enter a new key / Delete key | `new-key` / `delete-<key_id>` |
| New key | Back to inventory / Save new key | `back` / `save-key` |
| Roster | Scan a computer’s code / Use a typed invite instead | `scan-computer` / `make-invite` |
| Scan | Back to roster / Read pasted code | `back` / `read-code` |
| Scan, code read | Back to roster / Pair this computer / Scan a different code | `back` / `pair-scanned` / `scan-again` |
| Roster, pending computer | Compare fingerprint | `inspect-<device_id>` |
| Roster, paired computer | Remove computer | `remove-<device_id>` |
| Invite | Back to roster / Copy join command / Return to post | `back` / `copy-invite` / `invite-home` |
| Settings | Enable request alerts / Disable request alerts | `toggle-push` |
| Settings | Delete this vault | `delete-vault` |
| Confirmation | End this lease / End every lease / Permanently delete key / Remove and revoke leases / Replace stored key / Delete the vault for good | `confirm-action` |
| Confirmation | Keep as is | `keep-current` |

A timed preset appears only if permitted. A ceiling identical to a preset shares its button. Durations use whole hours when divisible by 3600, whole minutes when divisible by 60, and exact seconds otherwise. The initial choice never exceeds the requested time or key limit. A single use is also time-limited to the lesser of 300 seconds and the key limit.

| Element or assertion | ID or selector |
| --- | --- |
| Current screen | `#app[data-screen]` and `#screen-title`. Screen values are `loading`, `setup`, `recovery`, `home`, `review`, `keys`, `add`, `devices`, `scan`, `invite`, `settings`, `log`, `confirm`. |
| Phone name, optional hub address | `#phone-name`, `#hub-url` |
| Account email and emailed code | `#account-email`, `#email-code` |
| Restore input / one-time recovery output | `#restore-code` / `#recovery-code` |
| Number waiting / live lease register | `#waiting-count` / `#live-leases` |
| Lease row, remaining time and gauge | `[data-lease="<lease_id>"]`, then `.timer` and `progress` inside it |
| Request quotation / selected duration | `#agent-reason` / `button[aria-pressed="true"]` |
| Fingerprint output / manual comparison checkbox | `#fingerprint` / `#matched` |
| Incoming value hint | `#value-hint` |
| Local key identifier and value | `#key-name`, `#key-value` |
| Policy fields, shared by incoming and local keys | `#policy-hosts`, `#policy-header`, `#policy-limit` (seconds) |
| Permitted-use checkboxes | `#mode-http`, `#mode-ssh`, `#mode-fill`, `#mode-run` |
| Inventory row / roster row / event row | `[data-key="<key_id>"]` / `[data-device="<device_id>"]` / `[data-event="<seq>"]` |
| Pairing camera (when available) / pasted code | `#viewfinder` / `#pair-code` |
| Scanned computer name and fingerprint | `#scanned-name` / `#fingerprint` |
| Full CLI pairing command | `#invite-command` |
| Action feedback and hub failures | `.notice[role="status"]`; errors also have `.error` |

For the existing browser scenario, select **Use a typed invite instead**, return from the invite with **Return to post**, press **Review next item** and compare the fingerprint before checking **I compared every group**. Open each subsequent deposit or request with **Review next item**. The lease countdown is already on the post after granting access. **End all leases** opens the confirmation, where **End every lease** applies the change. **Event journal** opens the reverse-chronological record.

## Verification

The repository’s browser, end-to-end, accounts and admission suites passed locally. Headless Chrome exercised setup, fingerprint comparison, an incoming key, an access decision, lease use and revocation, pasted pairing, reload and deletion with a virtual passkey. Separate light and dark layout checks covered phone and desktop widths, including signup with a local test account and the scanner with a simulated camera. Physical phone and camera behavior remain unverified.
