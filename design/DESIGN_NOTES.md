# secret-agent design notes

The phone answers “May this session use this key?” The computer answers “What access is open?” A lease begins with the same secret name, session identifier, and time limit on both screens. The worked example follows Claude Code session `c7a2` on Atlas MacBook using `stripe.prod`.

## Colour and type

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| Canvas `--bg` | `#f7f7f2` | `#131b16` | Gallery and website background |
| Surface `--paper` | `#fffffb` | `#1b261e` | Phone screens, popover, cards |
| Text `--ink` | `#192820` | `#f0f4e9` | Titles, operations, and values |
| Secondary `--muted` | `#556459` | `#b1c1b3` | Captions and supporting identities |
| Rule `--line` | `#cbd2c8` | `#3b4b40` | Rows, controls, and inactive tracks |
| Active ink `--green` | `#136649` | `#a6f2c3` | Verification, selected leases, running time |
| Action `--active` | `#a6f2c3` | `#a6f2c3` | Biometric action fill, with `#153624` text |
| Warning `--warn` | `#8a4b13` | `#f5be81` | Production marker and agent-written explanation |
| Warning surface `--warm` | `#fff0d9` | `#382c1e` | Background behind cautionary text |

System sans-serif keeps the iOS controls familiar and the site available offline. Display titles use tight tracking and fluid sizing. Phone titles are 29 px, phone body text is 14 px, and supporting text is 12 px. System monospace with tabular numerals keeps clocks stable as seconds change. Commands, process IDs, key hints, and fingerprints use the same family.

Screen content uses compact 6–16 px gaps. The gallery adds 20 px between frames and more space between rows. Rounded corners distinguish devices, content surfaces, and controls at 38, 14, and 6–8 px respectively. Both themes follow the operating system.

## Time and controls

- The ring starts at twelve o’clock. Its arc is the remaining duration divided by the issued duration. The time in the centre gives the same information numerically. The website’s larger dial adds minute marks.
- A lease bar carries the same ratio into the narrower menu bar popover. Phone and popover timers derive remaining time from elapsed wall time, including time spent in a background tab. Revocation and expiry replace the clock with a text state.
- A verified device has a shield and a text label. Production and agent-authored copy use amber with explicit labels. The approval view keeps the claimed reason apart from the operation the daemon reports.
- The phone lease picker uses native radios, a visible selected state, and disabled durations above policy. Primary actions and phone controls have a minimum 44 px target. Keyboard focus has a visible outline.

## Screen decisions

**Phone.** The destination, secret, and production marker come first. Computer identity, process, session, and the agent’s own reason follow before the user chooses a duration. Key registration shows the source, character count, and final four characters. Its selectors allow the user to tighten the proposed policy. Devices place the pairing fingerprint beside the add action. Setup gives the recovery code its own screen so the user can copy all thirteen groups before dismissing it.

**Computer.** The menu bar presents active leases before the pending queue, with immediate revocation at the top. Pending items direct the user to the phone. Adding a key explains local sealing and the subsequent phone confirmation. The Linux transcript mirrors the status, actions, and pending destination. The agent transcript shows the waiting state and both possible outcomes.

**Website.** The hero shows 12:48 remaining on a fifteen-minute lease. The request, approval, and expiry sequence leads into HTTP, SSH, and command execution, with browser filling alongside them. The hosting comparison keeps relay operations separate from vault custody. The quick start gives a client setup command and an MCP configuration.

## Mockup behaviour

Open `index.html` directly. All four HTML files include their own styles, icons, and any interaction code. Phone decisions, biometric actions, pairing information, and recovery data are illustrative. The phone frames show independent moments in the workflow. The Mac key-registration preview accepts sample input in memory and clears it on submission. It performs no encryption, file-content reads, or network transfer. Reloading resets the examples.

The Linux and agent transcripts and website monitor are snapshots. The package name, pairing command, and MCP invocation use the brief’s working name and illustrate the intended setup.
