# Gantry — Agent & Engineering Guide

## Architecture

Thin, acyclic Rust workspace (`edition = "2024"`, `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`panic`):

- `crates/gantry-scaleset`: Pure-Rust GitHub Actions Runner Scale Set HTTP/JSON client and capacity controller.
- `crates/gantry-policy`: Configuration schema, Linux PSI/memory polite admission rules, and pre-acquisition trust-tier workflow guards.
- `crates/gantry-vm`: Pluggable `VmBackend` trait, Cloud Hypervisor driver, CoW disk cloning, per-VM `nftables` egress isolation, and host readiness probing.
- `crates/gantry-cli`: Single `gantry` binary CLI and daemon entrypoint.

## Threat Model & Boundaries

- **Guest -> Host OS:** Hardware KVM / Apple `Virtualization.framework` isolation; 1 job = 1 ephemeral VM destroyed on exit. Never default to shared-kernel containers.
- **Guest -> Host LAN:** Per-VM point-to-point `/30` TAP with `nftables` hard-dropping RFC1918, Tailscale CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), loopback, and IPv6 ULA/link-local. Only explicit host cache proxy + DNS + public internet are allowed.
- **Peer Host -> Repo Secrets:** `TrustTier::UnprivilegedPeer` inspects `JobAvailable` (`workflow_ref`, `event_name`, `repository`) *before* calling `AcquireJobs` and refuses release/deploy workflows and events.
- **Secrets in logs:** Registration tokens, Actions admin JWTs, message queue SAS URLs, and JIT configs must always be redacted in `Debug` impls and error messages.

## Verification

Run the full local gate before committing or opening a PR:

```bash
./scripts/check
```

All tests live in external `tests/` directories compiled against each crate's public API (no inline `#[cfg(test)]` modules in `src/`).
