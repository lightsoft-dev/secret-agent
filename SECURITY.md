# Security

secret-agent holds other people's keys, so we want to hear about any way around it.

## Reporting

Report privately through GitHub: the repository's **Security** tab → **Report a vulnerability**. Please do not open a public issue or pull request for a security problem.

Say what you did, what you expected, and what happened. A failing test or a short script helps most.

## What counts

Anything that lets someone other than the phone's owner read a value, approve or stretch a lease, send a value to another computer, or change a key's stored policy. That includes the hub (`hub/`, `hub-cf/`), the daemon and CLI (`agent/`), the phone apps (`pwa/`, `apps/`) and the protocol (`spec/PROTOCOL.md`).

The limits the README already lists under "What does not hold yet" are known. A practical attack on one of them is still worth a report.

## Status

This is early software with no stable release yet. Fixes go to `main`.
