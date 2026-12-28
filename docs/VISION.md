# Vision

Gantry is an open-source, multi-OS disposable virtual machine platform where coding agents, developers, and CI jobs lease a clean Linux, Windows 11 Pro, or macOS machine, run CLI or desktop workloads with strict network isolation, collect host-observed evidence, and guarantee cleanup without freezing the host computer.

## Why Gantry exists

Local microVM tools in 2026 solve Linux-only sandboxes well, yet engineers and coding agents still have to verify software across Linux, Windows 11 desktop sessions, and macOS on Apple Silicon. Today that means singleton persistent VMs, fragile shell wrappers, no shared lease locking, Windows `schtasks` workarounds, Fair Source vendor lock-in on macOS, or workstation freezes when VMs race against local builds.

Gantry replaces those ad-hoc scripts with one calm, agent-first control plane backed by the best native hypervisor on each platform:

- **Cloud Hypervisor** on Linux KVM for fast, full-distro Linux microVMs that run Docker, rootless Podman, Testcontainers, Playwright, and `workerd` without nested KVM.
- **QEMU `q35` with OVMF Secure Boot and `swtpm`** on Linux KVM for Windows 11 Pro and desktop Linux VMs, replacing `schtasks` with a split Session 0 and Session 1 guest agent plus independent host QMP screenshots.
- **A signed Swift `Virtualization.framework` helper (`gantry-vz-helper`)** on Apple Silicon for macOS 27 (`DiskImageKit` overlays, `VZMacGuestProvisioningOptions`, global 2-VM macOS cap) and Linux arm64 guests under an OSI open-source licence.

## Design principles

1. **One control plane, three native drivers.** Share leases, receipts, exit codes, admission, and framed guest RPC across operating systems. Keep hypervisor internals separate and native per platform.
2. **Host usability comes first.** Launch foreground VMM processes inside Cede scopes so sessions, builds, and VMs share one host memory and pressure budget.
3. **Default to no network card.** `none` and `mediated` modes boot without a guest NIC. Use `vsock` host brokers when a guest needs an LLM proxy, MCP tools, or package mirrors without seeing real credentials.
4. **Disk cloning over live RAM forking.** Provision from immutable templates via mandatory copy-on-write reflinks, `qcow2` overlays, or `DiskImageKit` overlays. Use a single pre-booted clean standby slot only when the host has verified spare RAM.
5. **Honest security boundaries.** State clearly what hardware virtualization protects (the host from the guest) and what it does not protect (guest memory from a remote host's root administrator). Keep friend-owned peer compute strictly restricted to public, secret-free, non-required workloads.
6. **Zero mandatory cloud or telemetry.** Dual-licensed under MIT or Apache-2.0, local-first, with zero default phone-home analytics.

## Product family boundaries

Gantry composes with adjacent tools through narrow contracts without a shared database, compulsory daemon, or coupled release cycle:

- **Cede** decides whether the host can afford a workload and enforces Linux cgroup v2 memory limits and freeze protection. Gantry launches VMMs inside Cede scopes rather than building a competing host governor.
- **Open Agent Platform (OAP)** owns agent sessions, host credential proxies (`SecretBackstop`), host-extracted diffs, Orbs, and publishing. OAP drives Gantry through a persistent framed Unix socket (`oap.runner.v2`).
- **Baro** owns historical performance investigation and incident reports. Gantry does not build a telemetry dashboard.
- **Pace** owns AI quota and spend tracking.
- **Passdown** owns verified cross-agent lessons and handoff notes.
- **ProofRig** owns brownfield fault scenarios and withheld-schedule grading. ProofRig can run its grader inside fresh Gantry VMs while keeping schedules invisible to the guest and agent.
- **Latis** owns post-quantum cryptography scanning and wire verification.
- **Verify skills** own application-level pass or fail judgements. Gantry records host-observed VM evidence without interpreting whether an application is correct.
