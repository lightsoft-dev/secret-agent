# Set up secret-agent on this computer

The user does the steps on the phone. Ask before you install anything.

1. **Phone.** The user opens <https://secret-agent.dev/app/>, adds it to the home screen, creates a
   vault, and writes down the recovery code. The code is for them only: never ask for it.
2. **Command line tool** (macOS, or Linux, which is not tested yet). With the user's agreement:
   ```
   curl -fsSL https://secret-agent.dev/install.sh | sh
   ```
   It puts `secret-agent` in `~/.local/bin` and changes nothing else. If that folder is not on the
   `PATH`, use the full path.
3. **Give the daemon its own account** (recommended). Ask the user to run this in their own terminal:
   it needs their password. Without it, any program running as the user can read this computer's key.
   ```
   sudo "$(command -v secret-agent)" service install
   ```
   Run it again after each update of `secret-agent`; the pairing stays.
4. **Pair.** Ask the user to run this in their own terminal, because they have to scan the code it
   draws. It waits 10 minutes.
   ```
   secret-agent pair
   ```
   On the phone: **Device roster → Scan a computer's code**. With their own hub:
   `secret-agent pair --hub https://hub.example.com`.
5. **Check.** `secret-agent status` shows `active`. Then `secret-agent ls`.

If `status` says:

- `waiting for the hub's host`: a self-hosted hub admits computers by hand. Its admin runs
  `secret-agent-hub devices` and `secret-agent-hub admit ID` there.
- `hub unreachable`: check the network, and the hub's address in the same output.
- `not enrolled`: the phone removed this computer, or the vault was deleted or recovered. To pair
  again, the user deletes `~/.secret-agent/device.json` and runs `secret-agent pair`. If `status` said
  that the daemon runs as an account of its own, the user runs `sudo secret-agent service uninstall`
  and then `sudo secret-agent service install` instead of deleting the file.

## Optional: MCP

The same tool is an MCP server, for agents that cannot run commands:

```
claude mcp add secret-agent -- secret-agent mcp
```

Other clients: command `secret-agent`, arguments `["mcp"]`. Use the full path if the client does not
find it. An agent that can run commands needs only this skill.
