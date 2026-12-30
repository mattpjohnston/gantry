# Gantry Architecture

## One Agent-Native Control Plane, Three Native OS Drivers

Gantry separates **portable lease, admission, guest-RPC, and receipt semantics** from **OS-specific hypervisor drivers**:

```text
Callers
  ├── Agents & humans: `gantry` CLI (`--json`, exit codes 0/1/2/3/70/75/77/124) + optional thin MCP (≤4 tools)
  ├── Remote (M4):     `gantry daemon stdio` (zero listening ports over SSH / `pair-transport`)
  └── GitHub CI (M4):  outbound-only Scale Set adapter (`gantry-scaleset` or Go `actions/scaleset`)
                       (Future OAP Orb/VM coupling remains open / undecided until OAP reaches Orbs.)
                         │
                         ▼
gantryd Control Plane (unprivileged Rust, declarative policy)
  ├── Durable Lease Ledger: owner (`run_id`), `--key` idempotency, hard TTL + idle timer,
  │                         `--keep-on-fail-secs` (stopped disk only), crash & `pidfd`/Cede reconciliation
  ├── Host Admission:       optional Cede (`cede run --service --stop-on-disconnect`)
  │                         or first-class `Direct` (`FallbackHost`) when Cede is absent
  ├── Host-Observed Receipts (`gantry.receipt/v1`): separates host facts from untrusted guest claims
  └── Guest RPC & Brokers:  `gantry-guest-protocol` framed `vsock` / `virtio-serial` exec, copy,
                            GUI launch, screenshots, TCP forward (`gantry vm proxy`)
                         │
          ┌──────────────┼──────────────────────┐
          ▼              ▼                      ▼
  Cloud Hypervisor   QEMU q35 + swtpm     gantry-vz-helper (Swift, M2)
  Linux KVM          Windows 11 / GUI     Apple Silicon (macOS 27 + Linux arm64)
```

## Core Architectural Rules

1. **Optional Cede admission with first-class `Direct` fallback.** When installed and enabled, Cede owns whole-host memory/PSI admission and cgroup v2 freeze protection (`cede run --service --stop-on-disconnect`, `cede cancel`/`inspect` safe teardown, pause-aware deadlines). When Cede is absent or disabled, `AdmissionWrapper::Direct` (`FallbackHost`) stays first-class so Gantry carries zero hard dependency on Cede.
2. **Disk-first provisioning, never silent multi-GB fallback copies.** Linux uses raw ext4 images on `btrfs` with mandatory `FICLONE` reflinks (`ClonePolicy::ReflinkOnly`, explicit Cloud Hypervisor v54+ `image_type: "Raw"`). M2 adds an optional minimal PID-1 Linux template (`gantry-guest-agent` as PID 1 with `signalfd` + `waitpid(-1, WNOHANG)`, kernel `virtio_rng`, kernel-cmdline networking skipping DHCP) alongside the full systemd `linux-vm` image. Windows 11 uses generalized `qcow2` overlays + private `nvram.qcow2` + isolated `swtpm` state per lease. macOS 27 (M2) uses `DiskImageKit` stacked overlays + `VZMacGuestProvisioningOptions`.
3. **Three explicit network isolation tiers:**
   - `none`: **no guest NIC at all** (`eth0` absent; `vsock`/serial control + bounded artifact export only).
   - `mediated`: **no guest NIC** (`eth0` absent); M3 adds host credential-mediating `vsock` brokers (with `Authorization: Basic` placeholder substitution, opt-in query substitution, actionable unknown-secret `403`, orthogonal host allowlists, and IPv6-embedded IPv4 SSRF canonicalization). Today in M1, explicit `secret_env` values still enter guest processes and are redacted from host logs/receipts.
   - `filtered`: M1 ships only the strict IPv6-dropped per-VM `nftables` ruleset generator (`gantry firewall preview`); `gantryd` rejects `NetworkSpec::Filtered` with exit `77` until M4 enforcement lands (comparing narrow socket-activated `gantry-net-helper` with `CAP_NET_ADMIN` TAP + `nftables` against an unprivileged userspace egress alternative using `smoltcp` + `synthetic` DNS + HTTP/TLS/`--tcp-map`/exec-only Git-over-SSH proxy across Linux, Windows guests, and macOS VZ, noting Cloud Hypervisor lacks QEMU's plain stream-socket netdev).
4. **Windows GUI automation without `schtasks`.** A minimal Session 0 guest service manages transport and process supervision while a disposable standard-user Session 1 auto-logon helper launches visible GUI applications and captures DXGI/WGC frames; host-side QEMU QMP `screendump` provides an independent diagnostic screenshot even if the guest hangs.
5. **Cross-backend parity and guest-protocol resilience (M2).** Maintain one authoritative `docs/BACKENDS.md` matrix rejecting unsupported backend-specific knobs loudly. Signal EOF in-band (never relying on `vsock` half-close `shutdown(SHUT_WR)`), use credit-based output/stdin windows with bounded outbox high-water marks (plus a 250 ms / 64 KiB PTY post-exit drain if streaming/PTY exec is added), skip-and-resync on oversized frames, and validate headers before booting any resumed/external QEMU overlays.
6. **Zero-port remote execution (M4).** `gantry daemon stdio` speaks the `gantryd` protocol over stdin/stdout (SSH / `pair-transport`) so one binary serves local and remote hosts without opening TCP listeners, while remote daemons strictly refuse local host paths instead of resolving them on the wrong machine.
7. **Disk CoW + clean standby over live RAM forking.** Forking active VM memory duplicates userspace PRNG state, active sockets, and tokens, and Cloud Hypervisor falls back to eager RAM restore when shared memory is enabled. Gantry defaults to clean disk clones plus optional pre-booted standby slots when host memory headroom permits.
8. **Honest GitHub Scale Set & peer trust boundaries (M4).** Because GitHub can emit `JobAssigned` without `AcquireJobs` and an unprivileged peer host's root administrator can inspect ordinary VM memory/disk, peer compute requires dedicated scale sets restricted strictly to public, secret-free, non-required workloads (`cache-mode: none`).
