# Guard post

## Structure

The post has two jobs at a glance. A numbered queue shows how many decisions are waiting and names the next item. Beside it on a wide display, or immediately below it on a phone, the lease register shows who currently has access. The gate drawing lifts when a lease opens. Its caption gives the same information in words. Each lease has its own countdown and horizontal gauge, measured from the approval event to expiry. The register also gives the computer, session, permitted operation, target and use count.

**Review next item** opens the oldest waiting item. The review stays attached to its type and ID as new items arrive. If the record changes or disappears, the review ends. Completing a decision returns to the post. A second item needs a fresh tap. The roster also provides a direct route to pending fingerprint comparisons.

- **Access.** The phone checks the computer’s current keys against its locally paired keys. The review identifies the key, operation, target, session and requested duration. The agent’s reason is a separate quotation headed “Agent’s words.” The grant button states the selected duration. A policy or identity failure leaves only refusal available.
- **Pairing.** The name is explicitly supplied by the computer. The phone derives the fingerprint from its advertised public keys. Pairing requires both a readable fingerprint and the operator’s comparison.
- **Incoming key.** The phone opens the sealed value to compute a comparison hint. The operator can edit the proposed hosts, uses, header and lease ceiling before saving. A matching key name changes the action to replacement.
- **Post controls.** Key inventory, device roster, event journal and phone settings lead to individual screens. Invitations live in the roster. Notification permission and vault protection live in settings. Key deletion, device removal, local key replacement and lease revocation each have a separate confirmation screen.
- **Setup.** Creation and recovery share a phone-name field and an optional hub address. Creation follows the selected hub’s account requirement. A newly created recovery code appears once. Restoring takes over the existing vault and requires computers to pair again.

## Visual tokens

The signal plate is modeled on a mechanical gate indicator. A square-ended shutter shows the open or closed state. The queue count, caption and gauges carry the operational information even without color. The layout uses flat surfaces, one-pixel rules, 46 px minimum button heights, and native inputs. The grid changes to two columns at 740 px. Time updates in discrete seconds, with no animation in either motion preference.

| CSS token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--ground` / `--field` | `#f3f2ed` / `#fdfcf8` | `#181b1c` / `#222728` | Page and writable surfaces |
| `--ink` / `--muted` | `#222627` / `#555e60` | `#f2f2ed` / `#b0b6b6` | Headings, text and captions |
| `--line` | `#c2c6c2` | `#464d4e` | Rules and inactive gauges |
| `--panel` / `--panel-ink` | `#252b2c` / `#faf9f2` | `#292f30` / `#faf9f2` | Gate and queue |
| `--etch` / `--metal` | `#82908e` / `#424b4b` | Same | Gate structure and shutter |
| `--signal` / `--accent` | `#ffb057` / `#894800` | `#ffb057` / `#ffb057` | Gate edge, review entry and remaining time |
| `--action` / `--action-ink` | `#203dce` / `#ffffff` | `#adbaff` / `#122167` | Routine actions and focus |
| `--danger` | `#ac3027` | `#ff968c` | Refusal, destructive actions and errors |

The local sans stack (`--sans`) starts with Helvetica Neue. Compact headings and plain-language controls use this face. The local monospace stack (`--mono`) starts with ui-monospace, SF Mono and Menlo. Identifiers, command text, fingerprints, timestamps, queue counts and remaining time use tabular figures. Neither stack downloads a font.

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
| Incoming key | Discard incoming key | `discard-key` |
| Inventory | Enter a new key / Delete key | `new-key` / `delete-<key_id>` |
| New key | Back to inventory / Save new key | `back` / `save-key` |
| Roster | Prepare pairing invite | `make-invite` |
| Roster, pending computer | Compare fingerprint | `inspect-<device_id>` |
| Roster, paired computer | Remove computer | `remove-<device_id>` |
| Invite | Back to roster / Copy join command / Return to post | `back` / `copy-invite` / `invite-home` |
| Settings | Enable request alerts / Disable request alerts | `toggle-push` |
| Confirmation | End this lease / End every lease / Permanently delete key / Remove and revoke leases / Replace stored key | `confirm-action` |
| Confirmation | Keep as is | `keep-current` |

A timed preset appears only if permitted. A ceiling identical to a preset shares its button. Durations use whole hours when divisible by 3600, whole minutes when divisible by 60, and exact seconds otherwise. The initial choice never exceeds the requested time or key limit. A single use is also time-limited to the lesser of 300 seconds and the key limit.

| Element or assertion | ID or selector |
| --- | --- |
| Current screen | `#app[data-screen]` and `#screen-title`. Screen values are `loading`, `setup`, `recovery`, `home`, `review`, `keys`, `add`, `devices`, `invite`, `settings`, `log`, `confirm`. |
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
| Full CLI pairing command | `#invite-command` |
| Action feedback and hub failures | `.notice[role="status"]`; errors also have `.error` |

For the existing browser scenario, return from the invite with **Return to post**, press **Review next item** and compare the fingerprint before checking **I compared every group**. Open each subsequent deposit or request with **Review next item**. The lease countdown is already on the post after granting access. **End all leases** opens the confirmation, where **End every lease** applies the change. **Event journal** opens the reverse-chronological record.

## Verification

Headless Chrome exercised the redesigned screens against the local hub and daemon with a virtual passkey. The run covered setup, recovery after clearing browser storage, fingerprint comparison, incoming-key storage, a 15-minute grant, lease use and revocation, refusal, inventory changes, device removal, history and reload. A second run used simulated signup-email and push services to verify the conditional controls and requests. Mobile dark-mode screenshots were inspected and the light layout was checked for horizontal overflow at 320 px.
