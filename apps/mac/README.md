# Secret Agent for Mac

A menu bar app around the `secret-agent` daemon. It shows live leases with their time left and requests waiting for the phone, ends leases, joins this Mac to a vault, and seals a new key for the phone. There is deliberately no approve button: approval happens on the phone.

The app bundles the `secret-agent` binary (daemon, CLI, MCP server) at `Secret Agent.app/Contents/MacOS/secret-agent`.

```
./build.sh                                   # ad-hoc signed, for this Mac
SIGN_IDENTITY="Developer ID Application: … (TEAMID)" NOTARY_PROFILE=name ./build.sh   # for distribution
"dist/Secret Agent.app/Contents/MacOS/Secret Agent" --snapshot out.png [--dark]      # draw the popover to a PNG
```

Needs macOS 13 or later. The build is for the architecture of the Mac it runs on.
