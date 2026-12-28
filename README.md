# Gantry

Agent-native, multi-OS ephemeral VM platform (Linux, Windows 11 Pro, and macOS) with Cede host-budget admission, host-observed receipts, and optional zero-ingress GitHub Actions Scale Set CI.

## Architecture: One Control Plane, Three Native OS Drivers

Gantry shares **one agent-native lease, policy, guest-RPC, and receipt control plane** across three native hypervisor drivers — never forcing one hypervisor to handle every guest OS:

| Guest Target | Native Driver | Storage & Clone | Guest Control & Display |
|---|---|---|---|
| **Linux** (headless CI & agent sandboxes) | **Cloud Hypervisor** (Linux KVM) | Raw ext4 on `btrfs` with mandatory `FICLONE` reflinks (`image_type: "Raw"`) | `virtio-vsock` guest agent; `none` (no NIC), `mediated` (`vsock` brokers), or `filtered` (`nftables`) |
| **Windows 11 Pro & Desktop GUI** (on Linux KVM) | **QEMU `q35` + OVMF Secure Boot + `swtpm`** | Per-lease `qcow2` overlay + private `nvram.qcow2` + isolated `swtpm` | Session 0 service + Session 1 desktop helper (kills `schtasks`) + host QMP `screendump` |
| **macOS 27 & Linux `arm64`** (Apple Silicon) | Signed Swift **`gantry-vz-helper`** (`Virtualization.framework`) | macOS 27 `DiskImageKit` stacked overlays + `VZMacGuestProvisioningOptions` | `LaunchDaemon` + `LaunchAgent` (ScreenCaptureKit) over `VZVirtioSocketDevice`, global 2-VM macOS cap |

## Portfolio Boundaries

- **Cede** owns whole-host memory/PSI admission, cgroup v2 enforcement, and freeze protection across sessions, builds, and VMs. Gantry launches foreground VMM processes inside Cede scopes rather than inventing a competing host scheduler.
- **Open Agent Platform (OAP)** owns agent sessions, host credential proxies (`SecretBackstop`), host-extracted diffs, Orbs, and publishing. Gantry plugs into OAP via persistent framed `oap.runner.v2` (Unix socket).
- **Gantry** owns disposable multi-OS VM lifecycles, owner-scoped leases/TTL/reconciliation, guest execution/GUI/screenshots, strict egress boundaries, host-observed receipts (`gantry.receipt/v1`), and optional GitHub Actions CI dispatch.

## Current Status (M0 / Early M1)

Implemented and tested locally:
- **`gantry-vm`** — Multi-OS `VmBackend` trait (`BootSpec`, `NetworkSpec::None|Mediated|Filtered`, `DisplaySpec`, `ClonePolicy::ReflinkOnly`), Cloud Hypervisor v54+ driver (`image_type: "Raw"`, real Unix-socket `vm.create`/`vm.boot`/`vm.shutdown` lifecycle, optional Cede scope wrapping), QEMU `q35`+OVMF+`swtpm` desktop VM driver with live QMP `screendump`, IPv4-only/IPv6-dropped filtered `nftables` ruleset generator, durable JSON lease ledger (`gantry.receipt/v1`), and multi-OS host readiness probe.
- **`gantry-policy`** — Validated `gantry.toml` (`AdmissionMode::Cede` default), fail-closed `TrustTier::UnprivilegedPeer` default-deny allowlist guard, and committed-memory-aware fallback capacity evaluator.
- **`gantry-scaleset`** — Async GitHub Actions Scale Set client (`AcquireJobs` with message-queue session bearer token, session PATCH refresh, JIT runner reference tracking, URL-scrubbed transport errors). Live GitHub CI scale-set dispatch is gated to Milestone 4.
- **`gantry` CLI** — `gantry doctor`, `gantry init`, `gantry config check`, `gantry firewall preview`, `gantry lease ...`, and `gantry probe-scaleset`.

Not yet implemented (tracked in roadmap):
- In-guest Linux/Windows/macOS `gantry-guest-agent` binaries (Session 0 + Session 1 Windows desktop helper).
- Signed Swift `gantry-vz-helper` for macOS 27 Apple Silicon (Milestone 2).
- `oap.runner.v2` Unix-socket bridge for OAP Orbs (Milestone 3).
- End-to-end GitHub Actions CI listener, `gantry-net-helper`, optional Falcondev Cache v2, and public-only peer pilot (Milestone 4).

## Documentation

- [docs/PRODUCT.md](docs/PRODUCT.md): Core promise, non-goals, and evidence rules
- [docs/VISION.md](docs/VISION.md): Product direction, design principles, and portfolio boundaries
- [docs/ROADMAP.md](docs/ROADMAP.md): Sequenced milestones (M1 to M4), acceptance criteria, and exclusions
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Multi-OS control plane and driver topology
- [docs/DESIGN.md](docs/DESIGN.md): CLI, JSON, exit-code, screenshot, and receipt contract
- [docs/SECURITY.md](docs/SECURITY.md): Threat model, isolation boundaries, and non-guarantees
- [CONTRIBUTING.md](CONTRIBUTING.md): Local checks and contribution rules

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) for acceptance criteria and exclusions:

1. **M1 — Multi-OS Lease Core + Linux & Windows 11 on Linux KVM:** Durable lease daemon, real Cloud Hypervisor Linux boots, real QEMU `q35`+`swtpm` Windows 11 boots under Cede scopes with Session 1 GUI helper + dual screenshots, replacing `scripts/vm` and `schtasks`.
2. **M2 — Apple Silicon Driver:** Signed Swift `gantry-vz-helper` using `Virtualization.framework`, macOS 27 `DiskImageKit`, and global 2-VM macOS concurrency cap.
3. **M3 — OAP Integration (`oap.runner.v2`):** Persistent streaming Unix-socket runner + `vsock`-to-UDS `ProxySocketPath` bridge for OAP Craft & Orbs.
4. **M4 — GitHub Actions Scale Set CI:** Live protocol verification (Rust `gantry-scaleset` vs official Go `actions/scaleset` adapter), `gantry-net-helper`, optional local Cache v2, and strictly public/secret-free peer pilot.

## Verification

```bash
./scripts/check
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
