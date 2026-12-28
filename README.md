# Gantry

Polite, hardware-isolated microVM runner for spare compute — starting with drop-in GitHub Actions CI.

Gantry is built around a clean two-layer architecture:
- **Core ephemeral compute fabric** (`gantry-vm`, `gantry-policy`, local NVMe cache/proxy, and post-quantum peer pairing): turns idle Linux workstations, Apple Silicon Macs, homelabs, or trusted friends' spare servers into polite, LAN-isolated, throwaway microVM execution slots.
- **Work-source adapters (GitHub Actions first):** v0.1–v1.0 executes the **drop-in GitHub Actions CI runner** use case flawlessly via `gantry-scaleset` — zero Kubernetes, zero inbound ports, zero workflow edits — while keeping the core microVM, admission, and cache crates workload-agnostic so local coding-agent sandboxes, heavy evals, and other forges (`Forgejo`/`Gitea`) plug in cleanly later.

## Status (v0.1 foundation)

Implemented and verified:
- **`gantry-scaleset`** — Pure-Rust async client for GitHub Actions Runner Scale Set APIs (personal-account repositories, organizations, and enterprises over outbound HTTPS long-polling with dynamic `X-ScaleSetMaxCapacity: 0..N` modulation).
- **`gantry-policy`** — Validated `gantry.toml` schema, Linux PSI + `MemAvailable` polite host admission controller, and pre-acquisition workflow trust-tier guard (`TrustTier::UnprivilegedPeer` blocks release/deploy workflows before calling `AcquireJobs`).
- **`gantry-vm`** — Workload-agnostic `VmBackend` trait + `GuestWorkload` contract, Cloud Hypervisor `vm.create` payload builder + copy-on-write rootfs cloning (`cp --reflink=always`), strict per-VM `nftables` egress isolation ruleset generator, and live host readiness prober.
- **`gantry` CLI** — `gantry doctor`, `gantry init`, `gantry config check`, `gantry firewall preview`, and `gantry probe-scaleset`.

Roadmap (see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)):
- **Milestone 1 (CI vertical slice):** Cloud Hypervisor microVM boot + golden Ubuntu 24.04 image + embedded local GitHub Actions Cache v2 server, dogfooded end-to-end on real CI runs.
- **Milestone 2 (Cross-platform & burst):** Apple Silicon backend (`apple/container` / `vfkit`) + read-through package/OCI proxy + optional cloud spot burst spillover.
- **Milestone 3 (Peer compute & general sandboxes):** Post-quantum peer compute sharing (`pair-transport`), Forgejo/Gitea adapter, and direct `gantry exec` ephemeral sandboxes for local agent runs and evals.

## Quick start

```bash
cargo build --locked
./target/debug/gantry doctor
./target/debug/gantry init owner/repo --output gantry.toml
./target/debug/gantry config check gantry.toml
./target/debug/gantry firewall preview
GH_TOKEN="$(gh auth token)" ./target/debug/gantry probe-scaleset owner/repo
```

## Verification

```bash
./scripts/check
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
