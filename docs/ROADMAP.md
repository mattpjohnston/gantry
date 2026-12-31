# Roadmap

Gantry is built in evidence-gated milestones. Each milestone closes a real operational gap before expanding scope.

## Current baseline (Milestone 1 complete and verified on `ws`)

- **Core crates & drivers:**
  - `gantry-guest-protocol`: framed RPC over `virtio-vsock` (Linux) and `virtio-serial` (Windows; generic dialer abstraction for future transports).
  - `gantry-guest-agent`: static Linux `musl` guest agent and split Windows Session 0 service + Session 1 standard-user auto-logon desktop helper (visible GUI launch, DXGI capture, explicit desktop lock/UAC state reporting, no `schtasks`).
  - `gantry-vm`: multi-OS `VmBackend` trait (`BootSpec::LinuxDirect`, `BootSpec::QemuUefi`, `BootSpec::MacOsVz`), NIC-less `NetworkSpec::None` and `NetworkSpec::Mediated`, `ClonePolicy::ReflinkOnly`, Cloud Hypervisor v54+ driver (`image_type: "Raw"`, bounded `vm.create`/`vm.boot` timeouts, optional Cede scope wrapping with `pidfd` + `cede cancel`/`inspect` teardown), foreground QEMU `q35` + OVMF Secure Boot (`smm=on`, `cfi.pflash01` secure) + `swtpm` 2.0 driver with `pcie-root-port` bridge and live QMP `screendump`, confined workspace export/diff (dropping `.git` and `.mcp.json`), strict IPv6-dropped per-VM `nftables` generator, and locked durable `LeaseStore` (`gantry.receipt/v1`).
  - `gantry-daemon` (`gantryd`): owner-scoped lease lifecycle, idle/hard TTL reaping, crash reconciliation, optional Cede pause-aware deadlines, and first-class `Direct` (`FallbackHost`) admission when Cede is absent.
  - `gantry-policy`: `gantry.toml` schema (`AdmissionMode::Cede` default, `FallbackHost` first-class), committed-memory-aware fallback capacity rules, and fail-closed `TrustTier::UnprivilegedPeer` allowlist guards.
  - `gantry-scaleset`: async GitHub Actions Scale Set client (session queue bearer token, session PATCH refresh, `RunnerReference` tracking, URL-scrubbed errors). Live CI dispatch is gated to Milestone 4.
  - `gantry-cli`: `gantry run|create|inspect|sync|exec|gui-launch|screenshot|diff|destroy|daemon|vm` alongside `doctor`, `init`, `config check`, `firewall preview`, `lease`, and `probe-scaleset`.
- **Live verification on `ws` (Live Proofs 1–4 passed):**
  - Linux Cloud Hypervisor under both optional Cede admission and Cede-free `Direct` (`FallbackHost`) admission.
  - Windows 11 Pro QEMU `q35`/OVMF/`swtpm` reaching `desktop_ready` (`session=1`) with disjoint `guest_dxgi` and `host_qmp` 1280×720 PNG captures.
  - 29 consecutive Linux Cloud Hypervisor disposable cycles including caller `kill -9`, `gantryd` `kill -9` + restart reconciliation, and concurrent `bg-compute cargo check` with zero orphaned leases or leftover overlays.
  - `dotfiles/scripts/vm` cutover (`vm list|start|stop|reset|screenshot` + `ssh linux-vm` / `ssh windows-vm` auto-start, zero `virsh`, zero `sudo`, zero external guest NICs).

## Post-M1 hardening and verification pass (complete)

Completed across PRs `#23`–`#37` (closing [gantry#18](https://github.com/mattpjohnston/gantry/issues/18) and [gantry#19](https://github.com/mattpjohnston/gantry/issues/19)):

- Out-of-workspace `fuzz/` crate (`cargo-fuzz` + 35 committed seeds, 4 targets: `guest_protocol_frame`, `workspace_extract`, `vmm_parsers`, `scaleset_messages`) and 3 stable `fuzz_corpus_replay` test suites (`#32`).
- Enforced third-party runtime dependency budget (`deps-budget.toml` + `./scripts/deps-budget` in `./scripts/check`) and per-crate `tokio` feature trimming (`#26`).
- Content-addressed `gantry template verify` rehashing template files against `manifest.json` SHA-256 digests (`#28`, `#29`).
- Per-lease `panic = "unwind"` containment in `gantryd` so one malformed frame or lease task panic cannot abort sibling leases (`#23`, `#25`).
- Defense-in-depth SSH and file confinement (`gantry vm ssh-config`, atomic per-lease `known_hosts` rotation, Linux/Windows `sshd` lockdown, guest loopback-only `TcpForward`, `workspace.rs` `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, special-bit stripping, and byte caps; `#23`, `#30`, `#31`).
- Interleaved benchmark harness (`scripts/bench` for `boot`, `exec`, `diff` measuring wall time, CPU, peak RSS, and 1-min load average, with `scripts/tests` wired into `./scripts/check`; `#34`).
- Normalized declarative plan dump (`--print-plan` / `--print-configure` parity across CLI and `gantryd`, deduplicating daemon bootstrap; `#33`).
- Remaining M1 review follow-ups closed across `gantry-vm` (`#35`), `gantry-daemon`/`gantry-cli` (`#36`), and Windows Session 0/1 `gantry-guest-agent` plus the `x86_64-pc-windows-gnu` Clippy CI gate (`#37`, including live Windows 11 Pro batch execution verification). OAP Orb/VM coupling marked not planned (`#27`).

## Milestone 2: Apple Silicon driver (macOS 27 and Linux arm64) and fast headless Linux

Tracked in [gantry#20](https://github.com/mattpjohnston/gantry/issues/20).

**Goal:** Run disposable macOS 27 GUI VMs and Linux `arm64` microVMs on Apple Silicon through the exact same `gantry` CLI, lease, and receipt contract, harden cross-backend parity and guest-protocol flow control, and offer a sub-second headless Linux boot option.

Deliverables:
- Thin signed Swift helper (`gantry-vz-helper`) driving `Virtualization.framework` over private IPC (preserving `#![forbid(unsafe_code)]` in Rust).
- macOS 27 `DiskImageKit` stacked overlays (strict `clonefile` fallback on older macOS, never silent full copies) and `VZMacGuestProvisioningOptions` for first-boot setup and auto-logon.
- macOS `LaunchDaemon` + `LaunchAgent` (ScreenCaptureKit and Accessibility) over `VZVirtioSocketDevice` with framed integrity checks.
- Global 2-VM concurrent macOS guest cap (Apple SLA 2B(iii) and `VZError.Code.virtualMachineLimitExceeded`) tracked separately from Linux `arm64` (`VZLinuxBootLoader`) guests.
- Authoritative `docs/BACKENDS.md` cross-backend feature parity matrix and shared driver conformance tests rejecting unsupported backend-specific knobs loudly across Linux Cloud Hypervisor, Windows QEMU, and Apple Silicon VZ.
- Optional minimal PID-1 Linux template (`gantry-guest-agent` as PID 1 with `signalfd` + `waitpid(-1, WNOHANG)`, kernel `virtio_rng` with no `rngd`, kernel-cmdline networking skipping DHCP) targeting `<1 s` cold boot for headless agent runs alongside the full systemd `linux-vm` template.
- Guest-protocol flow-control and resilience hardening: credit-based output/stdin windows with bounded outbox high-water marks and a 250 ms / 64 KiB PTY post-exit drain (if adding streaming/PTY exec), strictly in-band EOF (never relying on `vsock` half-close `shutdown(SHUT_WR)`), skip-and-resync on oversized frames, and pre-VMM disk header validation for any resumed/external QEMU overlays.

Acceptance criteria:
- Same `gantry run --spec ... --json` workflow executes a headless macOS GUI test with screenshot and a Linux `arm64` test on Apple Silicon, enforcing the 2-VM macOS cap cleanly.
- Conformance tests pass across all enabled drivers and reject unsupported knobs loudly.

## Milestone 3: Mediated egress hardening

Tracked in [gantry#21](https://github.com/mattpjohnston/gantry/issues/21).

**Goal:** Harden NIC-less `NetworkSpec::Mediated` host proxies against SSRF and credential-reflection pitfalls.

Deliverables:
- Hardened `NetworkSpec::Mediated` secret-placeholder substitution:
  - Substitute placeholders inside `Authorization: Basic` (base64 decode `user:pass`, substitute for allowed hosts only, re-encode).
  - Keep query-string replacement opt-in (`false` by default).
  - Fail closed with actionable `403` errors on unknown secret placeholders, naming the missing secret and listing available secret *names* (never values) so agents ask for the credential instead of working around it.
  - Keep secret host scopes orthogonal to general egress allowlists.
- IPv6-embedded IPv4 SSRF canonicalization before evaluating host-side allowlists/blocks: NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`, both server and client), and IPv4-mapped/compatible IPv6.
- **No OAP coupling:** OAP-specific Orb/VM wire protocols (such as `oap.runner.v2`) are not planned. Continue exposing Gantry's small composable `--json` CLI, `gantry.receipt/v1` artifacts, and mode `0600` local Unix socket.

Acceptance criteria:
- `Mediated` proxy tests cover `Authorization: Basic` substitution, opt-in query replacement, unknown-placeholder `403` responses, and all IPv6-embedded IPv4 SSRF encodings with zero credential leakage.

## Milestone 4: Remote execution, cross-OS filtered egress, and GitHub Actions Scale Set CI

Tracked in [gantry#21](https://github.com/mattpjohnston/gantry/issues/21).

**Goal:** Run disposable Gantry VMs remotely over zero-listening-port stdio pipes, evaluate unprivileged cross-OS userspace egress against `CAP_NET_ADMIN` TAP + `nftables`, and run ephemeral zero-ingress GitHub Actions Linux jobs on dedicated or spare metal.

Deliverables:
- `gantry daemon stdio` framing mode: single multi-call binary speaking the `gantryd` protocol over stdin/stdout for zero-listening-port remote execution over SSH or `pair-transport`, with remote daemons strictly refusing local host paths instead of resolving them on the wrong machine.
- Unprivileged userspace egress evaluation: compare `smoltcp` + `synthetic` DNS + HTTP/TLS/`--tcp-map`/exec-only Git-over-SSH proxy (via host `ssh-agent`, no guest private keys) against narrow socket-activated `gantry-net-helper` (`CAP_NET_ADMIN` TAP + `nftables`). Account for uniform cross-OS support (Linux, Windows guests, macOS VZ `VZFileHandleNetworkDeviceAttachment`) and Cloud Hypervisor's lack of QEMU's plain stream-socket netdev (`vhost-user-net` vs. `nftables` for raw non-HTTP CI). Keep NIC-less `none`/`mediated` as the strongest default.
- One-day live protocol spike against a throwaway private repo comparing Rust `gantry-scaleset` vs. embedding a small Go `gantry-gh-adapter` wrapping official `actions/scaleset`.
- Separate scale sets per trust tier so GitHub's direct `JobAssigned` dispatch can never route sensitive jobs to unprivileged hardware.
- Optional separately supervised `falcondev-oss/github-actions-cache-server` (MIT) and pinned source-level runner fork only if measured CI timings justify the 63-day runner update upkeep.
- Strictly public, secret-free, non-required peer pilot over `pair-transport` (`cache-mode: none`, offline local kill switch, revocation destroys running guests).

Acceptance criteria:
- 100 consecutive disposable GitHub Actions jobs complete with zero orphaned leases, verified cancellation and controller-crash recovery, and measured wall-time and cost data against hosted runners.

## Explicit exclusions

- `libkrun` as default backend (cannot run Windows 11 Pro or macOS GUI guests, adds per-platform runner/`virtiofs` packaging, and remains gated by `CVE-2026-135101`).
- Live read-write host bind mounts or programmable JS VFS providers (conflicts with confined copy-in + host-computed diffs).
- Embedded JS hook engines or Node/TypeScript control-plane runtimes inside `gantryd`.
- Custom `qcow2` overlays on Cloud Hypervisor or hand-rolled crypto/TLS/HTTP/SSH parsers where audited minimal Rust crates suffice.
- Rewriting `gantry-guest-agent` in Zig (keep shared Rust protocol types across Linux, Windows, and macOS).
- Live RAM forking of active agent or desktop VMs (deferred until disk cloning and clean standby slots are measured and proven insufficient).
- Promoting untrusted PR or local-agent build overlays into shared caches.
- Running private repos, secrets, signing keys, or required checks on borrowed peer hardware.
- Re-implementing Cede's host cgroup governor or coupling Gantry to OAP's agent control plane.

## Preserved hard invariants

- `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic`, external black-box tests in `tests/`.
- Zero hard dependency on Cede: `AdmissionWrapper::Direct` (`FallbackHost`) remains first-class alongside optional Cede admission (`--stop-on-disconnect`).
- `NetworkSpec::None` and `NetworkSpec::Mediated` never attach a guest NIC.
- `NetworkSpec::Filtered` rulesets drop all IPv6 and never open DNS in offline mode (`gantryd` rejects live `filtered` mode with exit `77` until M4 enforcement lands).
- Cloud Hypervisor root disks declare `"image_type": "Raw"` explicitly and default to `ClonePolicy::ReflinkOnly`.
- Honest exit codes (`3` undetermined never folds into `0`).
- Secrets, JIT configs, and URL query strings stay redacted in debug output, errors, and receipts.
