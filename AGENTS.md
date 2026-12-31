# Gantry — Agent & Engineering Guide

## Architecture

Thin, acyclic Rust workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic`), sharing one agent-native multi-OS VM control plane over three native hypervisor drivers:

- `crates/gantry-guest-protocol`: Framed RPC wire codec and transports (`virtio-vsock` on Linux, `virtio-serial` on Windows via a generic dialer abstraction).
- `crates/gantry-guest-agent`: Static Linux `musl` guest agent and split Windows Session 0 service + Session 1 standard-user desktop helper (`win-custody` launch, DXGI capture, explicit desktop states).
- `crates/gantry-vm`: Multi-OS `VmBackend` trait (`BootSpec::LinuxDirect|QemuUefi|MacOsVz`, `NetworkSpec::None|Mediated|Filtered`, `AdmissionWrapper::Cede|Direct`), Cloud Hypervisor v54+ Linux driver (`image_type: "Raw"`, bounded boot timeouts, `pidfd` + Cede-safe teardown), foreground QEMU `q35` + OVMF Secure Boot + `swtpm` Windows/GUI driver with QMP `screendump`, confined workspace export/diff, strict IPv6-dropped per-VM `nftables` generator, locked durable `LeaseStore` (`gantry.receipt/v1`), and host readiness probe.
- `crates/gantry-daemon`: `gantryd` lease lifecycle daemon (owner-scoped leases, idle/hard TTL reaping, crash reconciliation, optional Cede pause-aware deadlines, first-class `Direct` fallback).
- `crates/gantry-policy`: Configuration schema (`AdmissionMode::Cede` default, `FallbackHost` first-class), committed-memory-aware fallback capacity rules, and fail-closed `TrustTier::UnprivilegedPeer` workflow allowlist guards.
- `crates/gantry-scaleset`: Async GitHub Actions Runner Scale Set HTTP/JSON client (session queue bearer token on `AcquireJobs`, PATCH session refresh, `RunnerReference` tracking, URL-scrubbed errors) and capacity controller.
- `crates/gantry-cli`: Single `gantry` CLI entrypoint (`run`, `create`, `inspect`, `sync`, `exec`, `gui-launch`, `screenshot`, `diff`, `destroy`, `daemon`, `vm`, plus `doctor`, `init`, `config check`, `firewall preview`, `lease`, `probe-scaleset`).

## Threat Model & Boundaries

- **Host Resource Governance:** Cede is optional (`AdmissionWrapper::Direct` / `FallbackHost` stays first-class with zero hard dependency on Cede). When enabled, Cede owns whole-host memory/PSI admission and cgroup v2 freeze protection, and foreground VMM processes launch under `cede run --service --stop-on-disconnect`.
- **Guest -> Host OS:** KVM / Apple `Virtualization.framework` isolation; 1 workload = 1 disposable VM with explicit `"image_type": "Raw"` on Cloud Hypervisor, mandatory reflink clones by default, and no read-write host bind mounts.
- **Guest -> Network:** `none` and `mediated` modes attach **no guest NIC at all** (`eth0` absent). M1 ships the `filtered` per-VM `nftables` ruleset generator (`gantry firewall preview`) dropping all IPv6 unconditionally, blocking RFC1918 / Tailscale CGNAT (`100.64.0.0/10`) / link-local (`169.254.0.0/16`) / loopback / host services, and never opening DNS in offline mode; `gantryd` rejects live `filtered` mode with exit `77` until M4 enforcement lands. Host credential-mediating `vsock` brokers are planned for M3 (explicit `secret_env` values enter guest processes today and are redacted in logs/receipts).
- **Honest Exit Codes & Product Boundaries:** Exit code `3` (`undetermined`) never folds into `0`. OAP Orb/VM coupling is not planned; keep Gantry independent behind its CLI, `--json`, and local Unix-socket contracts.
- **Peer Host Confidentiality:** Without SEV-SNP/TDX, a remote host administrator can inspect VM RAM/disk and forge results. Unprivileged peer scale sets must be separated from trusted scale sets and restricted strictly to public, secret-free, non-required workloads (`cache-mode: none`).
- **Secrets in Logs:** Registration tokens, Actions admin JWTs, queue access tokens, JIT configs, and `secret_env` values are redacted in `Debug` impls; transport errors strip URLs (`without_url()`).

Read [docs/PRODUCT.md](docs/PRODUCT.md), [docs/VISION.md](docs/VISION.md), [docs/ROADMAP.md](docs/ROADMAP.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/DESIGN.md](docs/DESIGN.md), and [docs/SECURITY.md](docs/SECURITY.md) for scope, contracts, and threat boundaries.

## Verification

- Focus on one integration target with `cargo test --locked -p gantry-policy --test policy_rules`. Append `<test_name> -- --exact` for one case.
- Run `./scripts/test-fast` while editing for policy, guest frames and workspace export.
- Before committing or opening a PR, run `./scripts/check` for formatting, Clippy (including `x86_64-pc-windows-gnu` Clippy on `gantry-guest-agent` when installed; required in CI), locked workspace tests, cargo-deny, cargo-machete, deps-budget, and `scripts/tests` unit tests. It also runs ShellCheck and `lint-test-layout .` when installed. CI separately runs `gitleaks dir . --no-banner --redact`.
- For real CLI QA, follow [verify-gantry](.agents/skills/verify-gantry/SKILL.md) to check lease failure and retry in private state without a VM.

All tests live in external `tests/` directories compiled against each crate's public API (no inline `#[cfg(test)]` modules in `src/`).
