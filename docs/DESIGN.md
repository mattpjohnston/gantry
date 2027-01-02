# Design principles

## Did the guest run, and is it cleaned up?

Answer both questions first in human output and JSON. Separate a host deferral (`75`, `deferred`), a policy refusal (`77`, `policy_denied`), a hypervisor failure (`70`, `infra_failed`), an unknown post-crash state (`3`, `undetermined`), and a guest command failure (`1`, `guest_nonzero`). Never collapse host failures and guest exit codes into the same status.

Keep machine JSON on stdout and human diagnostics on stderr when `--json` is set. Show the same facts in text and JSON: `lease_id`, `owner`, `os`, `backend`, `state`, effective memory and vCPU limits, egress mode, timestamps, artifact paths, and permitted next actions. Never prompt interactively. A missing flag or decision returns `usage` or `policy_denied` naming what is missing.

## Agent and terminal CLI

- Make CLI plus `--json` the primary contract for agents with shell access, and expose the same schema over a mode `0600` local Unix socket for local callers and daemons (no OAP-specific coupling is planned).
- Keep any optional MCP adapter thin (at most four tools: `run`, `exec`, `inspect`, `destroy`) and return artifact paths plus short tails instead of dumping full logs into model context.
- Keep policy and launch configuration declarative-only (no embedded JS engine). Expose a normalized plan dump (`--print-plan` / `--print-configure`) so CLI and `gantryd` share one verified normalization contract.
- Make fail-closed errors actionable: name the missing flag, unsupported backend knob, or unknown secret placeholder (listing available secret *names*, never values) and state the next step.
- Respect the user's terminal font and colour scheme. Never rely on colour, ANSI art, or column position alone to convey state.
- Print explicit units (MiB, GiB, ms, s) attached to numbers and keep lease IDs, file paths, and copyable commands plain without decorative punctuation.
- Make active and recent leases discoverable after an agent crash or context compaction via `gantry lease list --owner <run_id> --json` (or `gantry vm list --json` for named workstation VMs).
- Keep `--keep-on-fail-secs` stopped on disk rather than paused in RAM so failed runs do not starve a workstation.

## Screenshots and host-observed evidence

- Distinguish guest-captured frames (Windows DXGI or Windows Graphics Capture, macOS ScreenCaptureKit) from host-captured frames (QEMU QMP `screendump`) in every receipt.
- Keep host-side screenshot capture working even when the guest agent is hung, at a login screen, or behind a secure desktop.
- Surface explicit Windows desktop states (`Booting`, `ServiceReady`, `UserLoggedOn`, `DesktopReady`, `DesktopLocked`, `SecureDesktopActive`) instead of timing out with a generic error.

## Future TUI, desktop, or web views

If Gantry adds a TUI, desktop view, or embedded web viewer, keep healthy leases neutral and quiet. Reserve warning or error colours for deferred, timed out, orphaned, or policy-denied states, always paired with a text label. Preserve the user's terminal font and colour ownership in raw CLI and terminal sessions; for any future TUI, desktop view, or embedded web viewer that renders its own typography, bundle self-hosted Geist Sans and Paper Mono with their licence files rather than relying on local font installation or external CDNs. Keep focus, keyboard flow, and selection steady during refresh, and respect reduced motion and forced colours.

## Unacceptable friction

- One agent resetting or killing another agent's VM because the runtime lacks owner-scoped leases.
- Hanging forever on a hypervisor control socket or leaking a VMM process after Cede or the caller disconnects.
- Reporting a guest failure as `ok`, or reporting `code: 0` when the host never observed the child exit.
- Requiring interactive SSH passwords or `schtasks` hacks to launch a GUI window in Windows.
