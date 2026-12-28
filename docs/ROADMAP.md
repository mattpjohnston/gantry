# Roadmap

Gantry is built in four evidence-gated milestones. Each milestone closes a real operational gap before expanding scope.

## Current baseline (M0 complete)

- Multi-OS `VmBackend` trait (`BootSpec::LinuxDirect`, `BootSpec::QemuUefi`, `BootSpec::MacOsVz`), NIC-less `NetworkSpec::None` and `NetworkSpec::Mediated`, `ClonePolicy::ReflinkOnly`, and `AdmissionWrapper::Cede` (`--stop-on-disconnect`).
- Cloud Hypervisor v54+ driver (`image_type: "Raw"`, keep-alive-safe Unix HTTP control, owned child exit status, live `vmm.ping` verified at 0.2 ms on `cloud-hypervisor v55.0`).
- Foreground QEMU `q35` + OVMF Secure Boot (`smm=on`, `cfi.pflash01` secure) + `swtpm` 2.0 driver + QMP `screendump` (verified live on QEMU 10.2.2 with a 921 KB framebuffer capture).
- Strict per-VM `nftables` ruleset generator dropping all IPv6 unconditionally and removing DNS from offline mode.
- Locked durable `LeaseStore`, `gantry.receipt/v1`, `gantry doctor`, `gantry lease`, and fixed `gantry-scaleset` session queue bearer auth.

## Milestone 1: Multi-OS lease core, guest agent, and replacing `scripts/vm`

**Goal:** Run disposable Linux (Cloud Hypervisor) and Windows 11 Pro (QEMU `q35` + `swtpm`) workloads end to end on a Linux KVM workstation under Cede admission, replacing `dotfiles/scripts/vm` and Windows `schtasks`.

Deliverables:
- Framed `gantry-guest-protocol` over `virtio-vsock` (Linux) and `virtio-serial` / signed `viosock` (Windows).
- `gantry-guest-agent` for Linux and split Session 0 service + Session 1 standard-user auto-logon desktop helper for Windows 11 Pro (visible GUI launch, DXGI or WGC capture, explicit desktop lock/UAC state reporting).
- Declarative `gantry run --spec <file.json> --json` and iterative `gantry create|sync|exec|screenshot|diff|destroy` commands backed by a host-owned lease reaper (`gantryd`).
- Confined host-side workspace export (dropping `.git` and `.mcp.json`) for trustworthy host diff extraction.
- Compatibility shim replacing `vm list|start|stop|reset|screenshot` and `ssh linux-vm` / `ssh windows-vm`.

Acceptance criteria:
- `gantry run` completes a clean Linux microVM check and a Windows 11 GUI launch + probe + host/guest screenshot on `ws`.
- Killing the calling agent mid-run still triggers lease teardown and removes overlays, NVRAM, TPM state, and sockets.
- Running a VM alongside concurrent local builds stays within Cede's memory budget without freezing the host.
- 25 consecutive disposable cycles complete with zero orphaned VMs, processes, or disk overlays.

## Milestone 2: Apple Silicon driver (macOS 27 and Linux arm64)

**Goal:** Run disposable macOS 27 GUI VMs and Linux arm64 microVMs on Apple Silicon through the exact same `gantry` CLI, lease, and receipt contract.

Deliverables:
- Thin signed Swift helper (`gantry-vz-helper`) driving `Virtualization.framework` over private IPC (preserving `#![forbid(unsafe_code)]` in Rust).
- macOS 27 `DiskImageKit` stacked overlays (strict `clonefile` fallback on older macOS, never silent full copies) and `VZMacGuestProvisioningOptions` for first-boot setup and auto-logon.
- macOS `LaunchDaemon` + `LaunchAgent` (ScreenCaptureKit and Accessibility) over `VZVirtioSocketDevice` with framed integrity checks.
- Global 2-VM concurrent macOS guest cap (Apple SLA 2B(iii) and `VZError.Code.virtualMachineLimitExceeded`) tracked separately from Linux arm64 (`VZLinuxBootLoader`) guests.

Acceptance criteria:
- Same `gantry run --spec ... --json` workflow executes a headless macOS GUI test with screenshot and a Linux arm64 test on Apple Silicon, enforcing the 2-VM macOS cap cleanly.

## Milestone 3: Open Agent Platform integration (`oap.runner.v2`)

**Goal:** Power OAP Craft sessions and M14 Orbs with hardware-isolated Gantry VMs while keeping credentials and diff authority strictly on the OAP host.

Deliverables:
- Persistent framed Unix-socket runner server implementing `oap.runner.v2` (`hello`, `prepare`, `spawn`, `exec`, duplex `stdin`/`stdout`/`stderr`/`exit`, `cancel_exec`, `quiesce`/`export`/`resume`, `inspect`, `delete`).
- Per-lease `vsock`-to-UDS bridge forwarding OAP's `ProxySocketPath` into NIC-less `NetworkSpec::Mediated` guests (`oap-placeholder-token`, `SecretBackstop`, canary checks intact).
- Optional thin `oap.plugin.v1` shim only if needed before OAP lands `oap.runner.v2`.
- Optional benchmark of `smolvm` behind `VmBackend` only after `libkrun` CVE-2026-135101 and HTTP `--mount-socket` support are verified.

Acceptance criteria:
- A live multi-turn OAP session runs inside a NIC-less Gantry Linux microVM with streaming exec, mid-turn cancel, host-extracted diff, offline verify, and zero credential exposure.

## Milestone 4: GitHub Actions Scale Set CI, optional cache, and public peer pilot

**Goal:** Run ephemeral, isolated GitHub Actions Linux jobs on dedicated or spare metal without inbound ports, Kubernetes, or host freezes.

Deliverables:
- One-day live protocol spike against a throwaway private repo comparing fixing Rust `gantry-scaleset` vs embedding a small Go `gantry-gh-adapter` wrapping official `actions/scaleset`.
- Narrow socket-activated `gantry-net-helper` (`CAP_NET_ADMIN`) enforcing `NetworkSpec::Filtered` TAP + `nftables` with crash reconciliation.
- Separate scale sets per trust tier so GitHub's direct `JobAssigned` dispatch can never route sensitive jobs to unprivileged hardware.
- Optional separately supervised `falcondev-oss/github-actions-cache-server` (MIT) and pinned source-level runner fork only if measured CI timings justify the 63-day runner update upkeep.
- Strictly public, secret-free, non-required peer pilot over `pair-transport` (`cache-mode: none`, offline local kill switch, revocation destroys running guests).

Acceptance criteria:
- 100 consecutive disposable GitHub Actions jobs complete with zero orphaned leases, verified cancellation and controller-crash recovery, and measured wall-time and cost data against hosted runners.

## Explicit exclusions

- Live RAM forking of active agent or desktop VMs (deferred until disk cloning and clean standby slots are measured and proven insufficient).
- Promoting untrusted PR or local-agent build overlays into shared caches.
- Running private repos, secrets, signing keys, or required checks on borrowed peer hardware.
- Re-implementing Cede's host cgroup governor or OAP's agent control plane inside Gantry.

## Preserved hard invariants

- `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic`, external black-box tests in `tests/`.
- Cede owns host admission; Gantry launches VMMs with `--stop-on-disconnect`.
- `NetworkSpec::None` and `NetworkSpec::Mediated` never attach a guest NIC.
- `NetworkSpec::Filtered` drops all IPv6 and never opens DNS in offline mode.
- Cloud Hypervisor root disks declare `"image_type": "Raw"` explicitly and default to `ClonePolicy::ReflinkOnly`.
- Secrets, JIT configs, and URL query strings stay redacted in debug output, errors, and receipts.
