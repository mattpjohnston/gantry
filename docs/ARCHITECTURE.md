# Gantry Architecture

## Two-Layer Design: General Spare-Compute Core, GitHub Actions CI First

Gantry separates the **workload-agnostic ephemeral microVM runtime** from **work-source adapters**:

```text
Work Sources (pluggable)
  ├── v0.1–v1.0: GitHub Actions Scale Set adapter (`gantry-scaleset`)  <-- ship flawlessly first
  ├── Later:     Direct CLI / Agent / Eval sandboxes (`gantry exec`)
  └── Later:     Forgejo / Gitea / custom queue adapters
                         │  GuestWorkload (entrypoint, env, redacted secret_env, egress)
                         ▼
Core Ephemeral Compute Runtime
  ├── Polite Admission (`gantry-policy`): Linux PSI + cgroup v2 / macOS idle & thermal -> 0..N slots
  ├── MicroVM Isolation (`gantry-vm`):   VmBackend trait (Cloud Hypervisor / apple/container / vfkit)
  │                                      + CoW rootfs clones + strict per-VM nftables egress rules
  ├── Local Cache Plane (Milestone 1):   NVMe GitHub Cache v2 + read-through package/OCI proxy
  └── Peer Compute Sharing (Milestone 3): Post-quantum X25519MLKEM768 pairing (`pair-transport`)
```

## Core Design Principles

1. **Zero-ingress outbound control plane:** The GitHub adapter speaks `_apis/runtime/runnerscalesets` over outbound HTTPS long-polling — no inbound ports, no public webhook server, no Kubernetes. Works identically on personal-account repositories (`runnerGroupId: 1`) and GitHub organizations.
2. **Keep scale-set sessions open while yielding:** Rather than tearing down a message session when the host is busy (which triggers GitHub's session-reopen assignment stall), Gantry keeps the long-poll session alive and dynamically advertises `X-ScaleSetMaxCapacity: 0..N` based on live Linux PSI (`cpu`/`io`/`memory`), available RAM headroom, and manual pause state. Jobs wait cleanly in GitHub's queue without ticking their job timeout clocks.
3. **Ephemeral microVMs, never shared-kernel containers:** Every workload gets a fresh Cloud Hypervisor KVM microVM (or Apple Silicon `apple/container` / `vfkit` VM) booted from a copy-on-write cloned golden rootfs (`cp --reflink=always` on btrfs/XFS/ZFS) and destroyed immediately after completion.
4. **Workload-agnostic VM boundary:** `gantry-vm` accepts a generic `GuestWorkload` (`entrypoint`, `env`, redacted `secret_env`) and knows nothing about GitHub Actions — keeping future local coding-agent sandboxes and heavy evals a thin adapter on the exact same engine.
5. **Strict per-VM egress isolation:** Each microVM connects via a dedicated `/30` TAP protected by a per-VM `nftables` table blocking all RFC1918, Tailscale CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.0.0/16`), loopback, and IPv6 ULA/link-local ranges while permitting only the host cache proxy, DNS, and public internet (or cache-proxy-only offline mode).
6. **Pre-acquisition trust-tier enforcement:** Borrowed/peer nodes inspect `JobAvailable` (`owner`, `repo`, `jobWorkflowRef`, `eventName`) *before* calling `AcquireJobs`, refusing sensitive deploy/release workflows at the protocol boundary.
7. **Zero-workflow-change local caching (Milestone 1):** An embedded GitHub Actions Cache v2 server verifies the runner's GitHub OIDC JWT, serves `actions/cache`, `setup-*`, and BuildKit `type=gha` from local NVMe at GB/s speeds, and forwards artifacts/logs transparently to GitHub.
