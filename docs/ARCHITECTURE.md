# Gantry Architecture

## One Agent-Native Control Plane, Three Native OS Drivers

Gantry separates **portable lease, admission, guest-RPC, and receipt semantics** from **OS-specific hypervisor drivers**:

```text
Callers
  ├── Agents & humans: `gantry` CLI (`--json`, exit codes 0/1/2/3/70/75/77/124) + thin 4-tool MCP
  ├── OAP (M3):        persistent framed Unix socket (`oap.runner.v2`)
  └── GitHub CI (M4):  outbound-only Scale Set adapter (`actions/scaleset`)
                         │
                         ▼
gantry Control Plane (unprivileged Rust)
  ├── Durable Lease Ledger: owner (`run_id`), `--key` idempotency, hard TTL + idle timer,
  │                         `--keep-on-fail` (stopped disk only), crash reconciliation
  ├── Host Admission:       delegates to Cede (`cede run --service --need-mib ... --limit-mib ...`)
  ├── Host-Observed Receipts (`gantry.receipt/v1`): separates host facts from untrusted guest claims
  └── Guest RPC & Brokers:  framed `vsock` / `virtio-serial` exec, copy, GUI launch, screenshots
                         │
          ┌──────────────┼──────────────────────┐
          ▼              ▼                      ▼
  Cloud Hypervisor   QEMU q35 + swtpm     gantry-vz-helper (Swift)
  Linux KVM          Windows 11 / GUI     Apple Silicon (macOS 27 + Linux arm64)
```

## Core Architectural Rules

1. **Cede decides whether the host can afford the VM; Gantry runs it.** Foreground VMM processes (Cloud Hypervisor and QEMU) execute inside Cede-supervised cgroup v2 scopes so agent sessions, builds, and VMs share one host memory/PSI budget and never freeze an interactive workstation.
2. **Disk-first provisioning, never silent multi-GB fallback copies.** Linux uses raw ext4 images on `btrfs` with mandatory `FICLONE` reflinks (`ClonePolicy::ReflinkOnly`, explicit Cloud Hypervisor v54 `image_type: "Raw"`). Windows 11 uses generalized `qcow2` overlays + private `nvram.qcow2` + isolated `swtpm` state per lease. macOS 27 uses `DiskImageKit` stacked overlays + `VZMacGuestProvisioningOptions`.
3. **Three explicit network isolation tiers:**
   - `none`: **no guest NIC at all** (`eth0` absent; `vsock`/serial control + bounded artifact export only).
   - `mediated`: **no guest NIC**; guest accesses only explicitly authorized host brokers over `vsock` (LLM/MCP UDS proxy, immutable SHA-256 package mirror, lease-scoped cache).
   - `filtered`: unprivileged controller + narrow socket-activated `gantry-net-helper` (`CAP_NET_ADMIN`) installing per-lease TAP + `nftables` blocking RFC1918, Tailscale CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), host services, inter-VM traffic, and dropping IPv6 by default.
4. **Windows GUI automation without `schtasks`.** A minimal Session 0 guest service manages transport and process supervision while a disposable standard-user Session 1 auto-logon helper launches visible GUI applications and captures DXGI/WGC frames; host-side QEMU QMP `screendump` provides an independent diagnostic screenshot even if the guest hangs.
5. **Disk CoW + clean standby over live RAM forking.** Forking active VM memory duplicates userspace PRNG state (OpenSSL DRBG, Go runtime, Rust `ThreadRng`), active sockets, and tokens, and Cloud Hypervisor falls back to eager RAM restore when shared memory is enabled. Gantry defaults to clean disk clones plus optional pre-booted standby slots when host memory headroom permits.
6. **Honest GitHub Scale Set & peer trust boundaries (M4).** Because GitHub can emit `JobAssigned` without `AcquireJobs` and an unprivileged peer host's root administrator can inspect ordinary VM memory/disk, peer compute requires dedicated scale sets restricted strictly to public, secret-free, non-required workloads (`cache-mode: none`).
