# Gantry — Agent & Engineering Guide

## Architecture

Thin, acyclic Rust workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic`), sharing one agent-native multi-OS VM control plane over three native hypervisor drivers:

- `crates/gantry-vm`: Multi-OS `VmBackend` trait (`BootSpec::LinuxDirect|QemuUefi|MacOsVz`, `NetworkSpec::None|Mediated|Filtered`, `AdmissionWrapper::Cede`), Cloud Hypervisor v54+ Linux driver, foreground QEMU `q35` + OVMF Secure Boot + `swtpm` Windows/GUI driver with QMP `screendump`, strict IPv6-dropped per-VM `nftables` generator, locked durable `LeaseStore` (`gantry.receipt/v1`), and host readiness probe.
- `crates/gantry-policy`: Configuration schema (`AdmissionMode::Cede` default), committed-memory-aware fallback capacity rules, and fail-closed `TrustTier::UnprivilegedPeer` workflow allowlist guards.
- `crates/gantry-scaleset`: Async GitHub Actions Runner Scale Set HTTP/JSON client (session queue bearer token on `AcquireJobs`, PATCH session refresh, `RunnerReference` tracking, URL-scrubbed errors) and capacity controller.
- `crates/gantry-cli`: Single `gantry` CLI entrypoint (`doctor`, `init`, `config check`, `firewall preview`, `lease`, `probe-scaleset`).

## Threat Model & Boundaries

- **Host Resource Governance:** Cede owns whole-host memory/PSI admission and cgroup v2 freeze protection. Foreground VMM processes launch under `cede run --service --stop-on-disconnect`.
- **Guest -> Host OS:** KVM / Apple `Virtualization.framework` isolation; 1 workload = 1 disposable VM with explicit `"image_type": "Raw"` on Cloud Hypervisor, mandatory reflink clones by default, and no read-write host bind mounts.
- **Guest -> Network:** `none` and `mediated` modes attach **no guest NIC at all** (`eth0` absent). `filtered` mode uses per-VM `nftables` dropping all IPv6 unconditionally, blocking RFC1918 / Tailscale CGNAT (`100.64.0.0/10`) / link-local (`169.254.0.0/16`) / loopback / host services, and never opening DNS in offline mode.
- **Peer Host Confidentiality:** Without SEV-SNP/TDX, a remote host administrator can inspect VM RAM/disk and forge results. Unprivileged peer scale sets must be separated from trusted scale sets and restricted strictly to public, secret-free, non-required workloads (`cache-mode: none`).
- **Secrets in Logs:** Registration tokens, Actions admin JWTs, queue access tokens, JIT configs, and `secret_env` values are redacted in `Debug` impls; transport errors strip URLs (`without_url()`).

Read [docs/PRODUCT.md](docs/PRODUCT.md), [docs/VISION.md](docs/VISION.md), [docs/ROADMAP.md](docs/ROADMAP.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DESIGN.md](docs/DESIGN.md), and [docs/SECURITY.md](docs/SECURITY.md) for scope, contracts, and threat boundaries.

## Verification

Run the full local gate before committing or opening a PR:

```bash
./scripts/check
```

All tests live in external `tests/` directories compiled against each crate's public API (no inline `#[cfg(test)]` modules in `src/`).
