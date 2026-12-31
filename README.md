# Gantry

Agent-native, multi-OS ephemeral VM platform running Linux (Cloud Hypervisor) and Windows 11 Pro (QEMU `q35` + OVMF Secure Boot + `swtpm`) on Linux KVM today, with Apple Silicon `Virtualization.framework` planned for Milestone 2 and optional zero-ingress GitHub Actions Scale Set CI planned for Milestone 4. Optional Cede host-budget admission with first-class `Direct` fallback and host-observed receipts.

## Architecture: One Control Plane, Three Native OS Drivers

Gantry shares **one agent-native lease, policy, guest-RPC, and receipt control plane** across three native hypervisor drivers — never forcing one hypervisor to handle every guest OS:

| Guest Target | Native Driver | Storage & Clone | Guest Control & Display |
|---|---|---|---|
| **Linux** (headless CI & agent sandboxes) | **Cloud Hypervisor** (Linux KVM) | Raw ext4 on `btrfs` with mandatory `FICLONE` reflinks (`image_type: "Raw"`) | `virtio-vsock` guest agent; `none` (no NIC) today; `mediated` brokers (M3) and `filtered` enforcement (M4); optional PID-1 `<1 s` template in M2 |
| **Windows 11 Pro & Desktop GUI** (on Linux KVM) | **QEMU `q35` + OVMF Secure Boot + `swtpm`** | Per-lease `qcow2` overlay + private `nvram.qcow2` + isolated `swtpm` | Session 0 service + Session 1 standard-user desktop helper (kills `schtasks`) + host QMP `screendump` |
| **macOS 27 & Linux `arm64`** (Apple Silicon, M2) | Signed Swift **`gantry-vz-helper`** (`Virtualization.framework`) | macOS 27 `DiskImageKit` stacked overlays + `VZMacGuestProvisioningOptions` | `LaunchDaemon` + `LaunchAgent` (ScreenCaptureKit) over `VZVirtioSocketDevice`, global 2-VM macOS cap |

## Portfolio Boundaries

- **Cede (optional)** owns whole-host memory/PSI admission, cgroup v2 enforcement, and freeze protection across sessions, builds, and VMs. Gantry launches foreground VMM processes inside Cede scopes when installed and enabled, and keeps `AdmissionWrapper::Direct` (`FallbackHost`) first-class with zero hard dependency on Cede.
- **Open Agent Platform (OAP)** owns agent sessions, host credential proxies (`SecretBackstop`), host-extracted diffs, Orbs, and publishing. OAP/Gantry Orb or VM coupling is not planned; Gantry stays an independent composable `--json` CLI and local Unix-socket daemon.
- **Gantry** owns disposable multi-OS VM lifecycles, owner-scoped leases/TTL/reconciliation, guest execution/GUI/screenshots, strict egress boundaries, host-observed receipts (`gantry.receipt/v1`), and optional GitHub Actions CI dispatch.

## Current Status (Milestone 1 & Post-M1 Hardening Complete)

Implemented across all 7 workspace crates and verified live on `ws` (Live Proofs 1–4) plus the Post-M1 hardening pass (PRs `#23`–`#37`, closing `#18` and `#19`):
- **`gantry-guest-protocol`** — Framed RPC over `virtio-vsock` (Linux) and `virtio-serial` (Windows; generic dialer abstraction for future transports).
- **`gantry-guest-agent`** — Static Linux `musl` guest agent and split Windows Session 0 service + Session 1 standard-user desktop helper (fail-closed `.cmd`/`.bat` launch validation, `PATH`-before-`cwd` resolution, bounded DXGI idle retry + BGR-only black-frame rejection, session-isolated locking with `LockStrength` recovery, Application Event Log diagnostics, and `x86_64-pc-windows-gnu` Clippy CI gate).
- **`gantry-vm`** — Multi-OS `VmBackend` trait (`BootSpec`, `NetworkSpec::None|Mediated|Filtered`, `DisplaySpec`, `ClonePolicy::ReflinkOnly`), Cloud Hypervisor v54+ driver (`image_type: "Raw"`, bounded boot timeouts, `pidfd` + Cede-safe teardown, zombie reaping, `wait()` disconnect semantics), QEMU `q35`+OVMF+`swtpm` driver (`pcie-root-port` + live QMP `screendump`), confined workspace export/diff (`openat2`, special-bit stripping, bounded diff), strict IPv6-dropped `nftables` ruleset generator, and durable JSON lease ledger (`gantry.receipt/v1`).
- **`gantry-daemon` (`gantryd`)** — Owner-scoped lease lifecycle, idle/hard TTL reaping, crash reconciliation, per-lease `panic = "unwind"` containment, exact single-deadline half-closed TCP forward expiry, host-only keyed screenshot run reuse, optional Cede pause-aware deadlines, content-addressed `gantry template verify` rehashing, normalized `--print-plan`/`--print-configure`, and first-class `Direct` fallback.
- **`gantry-policy`** — Validated `gantry.toml` (`AdmissionMode::Cede` default, `FallbackHost` first-class), fail-closed `TrustTier::UnprivilegedPeer` default-deny allowlist guard, and committed-memory-aware fallback capacity evaluator.
- **`gantry-scaleset`** — Async GitHub Actions Scale Set client (`AcquireJobs` with session queue bearer token, session PATCH refresh, JIT runner reference tracking, URL-scrubbed transport errors). Live CI dispatch is gated to Milestone 4.
- **`gantry-cli` (`gantry`)** — `run`, `create`, `inspect`, `sync`, `exec`, `gui-launch`, `screenshot`, `diff`, `destroy`, `daemon`, `vm` (`vm ssh-config` included; `dotfiles/scripts/vm` cut over with zero `virsh`/`sudo`), plus `doctor`, `init`, `config check`, `firewall preview`, `lease`, `template verify`, and `probe-scaleset`.
- **Verification & Tooling** — Out-of-workspace `fuzz/` crate (4 `cargo-fuzz` targets, 35 committed seeds, stable corpus replay tests), enforced `deps-budget.toml` runtime dependency ceilings with trimmed per-crate `tokio` features, interleaved `scripts/bench` harness (`boot`, `exec`, `diff`), and `x86_64-pc-windows-gnu` Clippy in `./scripts/check` (when installed; required in CI).

Not yet implemented (tracked in roadmap & GitHub issues):
- Signed Swift `gantry-vz-helper`, `docs/BACKENDS.md` parity matrix, optional PID-1 Linux template, and flow-control hardening (Milestone 2, [gantry#20](https://github.com/mattpjohnston/gantry/issues/20)).
- Hardened `Mediated` secret/SSRF rules, `gantry daemon stdio`, unprivileged userspace egress evaluation, GitHub Actions CI listener, optional Cache v2, and public-only peer pilot (Milestones 3–4, [gantry#21](https://github.com/mattpjohnston/gantry/issues/21)).

## Documentation

- [docs/PRODUCT.md](docs/PRODUCT.md): Core promise, non-goals, and evidence rules
- [docs/VISION.md](docs/VISION.md): Product direction, design principles, and portfolio boundaries
- [docs/ROADMAP.md](docs/ROADMAP.md): Baseline (M1 + Post-M1 complete), M2–M4 deliverables, and exclusions
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Multi-OS control plane and driver topology
- [docs/DESIGN.md](docs/DESIGN.md): CLI, JSON, exit-code, screenshot, and receipt contract
- [docs/SECURITY.md](docs/SECURITY.md): Shipped M1 + Post-M1 threat model, planned M2–M4 controls, and non-guarantees
- [CONTRIBUTING.md](CONTRIBUTING.md): Local checks and contribution rules

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) for acceptance criteria and exclusions:

1. **M1 — Multi-OS Lease Core + Linux & Windows 11 on Linux KVM (complete):** Verified live across Cede and `Direct` Linux boots, Windows 11 Session 0/1 GUI + dual screenshots, 29-cycle crash/reconciliation stress, and `dotfiles/scripts/vm` cutover.
2. **Post-M1 — Hardening & verification pass (complete, [#18](https://github.com/mattpjohnston/gantry/issues/18), [#19](https://github.com/mattpjohnston/gantry/issues/19)):** Out-of-workspace `cargo-fuzz`, `deps-budget` + `tokio` trimming, `gantry template verify`, per-lease unwind containment, SSH/extraction confinement, interleaved `boot`/`exec`/`diff` benchmarks, normalized plan dump, and Windows guest-agent polish + CI cross-compile Clippy.
3. **M2 — Apple Silicon Driver & Fast Headless Linux ([#20](https://github.com/mattpjohnston/gantry/issues/20)):** Signed Swift `gantry-vz-helper`, `DiskImageKit`, 2-VM macOS cap, `docs/BACKENDS.md` parity matrix + conformance tests, optional `<1 s` PID-1 Linux template, and guest-protocol flow-control hardening.
4. **M3 — Mediated Egress Hardening ([#21](https://github.com/mattpjohnston/gantry/issues/21)):** `Authorization: Basic` substitution, opt-in query replacement, actionable unknown-secret `403`, and IPv6-embedded IPv4 SSRF canonicalization.
5. **M4 — Remote `stdio`, Cross-OS Filtered Egress & GitHub Actions CI ([#21](https://github.com/mattpjohnston/gantry/issues/21)):** `gantry daemon stdio`, userspace egress evaluation (`smoltcp` + synthetic DNS) vs. `CAP_NET_ADMIN` TAP+`nftables`, Rust vs. Go `actions/scaleset` live spike, trust-tier-separated scale sets, optional Cache v2, and public-only peer pilot.

## Verification

```bash
./scripts/check
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
