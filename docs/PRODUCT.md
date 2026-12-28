# Gantry product principles

Gantry is an open-source, multi-OS disposable virtual machine runtime for coding agents, local cross-OS testing, and optional zero-ingress GitHub Actions CI. It runs one agent-facing control plane over three native hypervisor drivers: Cloud Hypervisor for Linux, QEMU `q35` with OVMF Secure Boot and `swtpm` for Windows 11 Pro and desktop Linux, and a signed Swift `Virtualization.framework` helper for macOS and Linux arm64 on Apple Silicon.

## Core promise

- Answer "what actually ran, in which isolated OS, and is it cleaned up?" first.
- Give agents one consistent CLI and JSON contract across Linux, Windows 11, and macOS guests without SSH hacks, `schtasks` workarounds, or shared singleton VMs.
- Keep leases owned by a logical run ID with idempotency keys, idle timers, hard TTLs, and host crash reconciliation so an agent crash or context compaction never leaks a running VM.
- Separate host-observed facts (limits, timing, QMP screenshots, host-computed diffs, teardown) from untrusted guest claims (guest exit codes, stdout, stderr).
- Return unambiguous process exit codes (`0` ok, `1` guest nonzero, `2` usage, `3` undetermined, `70` infra failed, `75` deferred, `77` policy denied, `124` timed out) paired with `outcome.kind` in `gantry.receipt/v1`.
- Refuse silent degradation. Fail closed when copy-on-write cloning is unavailable under `ReflinkOnly`, when Cede defers capacity, or when an unowned post-restart VM cannot report a real exit code.

## Explicit non-goals

- Gantry does not own whole-host memory or PSI scheduling. Cede decides when a host can afford a VM and enforces cgroup v2 limits across sessions, builds, and VMs.
- Gantry does not orchestrate coding agent sessions, choose LLM models, hold provider credentials, or publish pull requests. Open Agent Platform (OAP) owns those tasks.
- Gantry does not grade adversarial fault packs or decide application correctness. ProofRig owns withheld-schedule grading, and repo verification skills own app checks.
- Gantry does not replace historical host performance investigation. Baro owns telemetry and slowdown forensics.
- Gantry does not force one hypervisor to run every OS, and does not default to live RAM forking across active workloads.
- Gantry does not claim confidentiality against a remote host administrator on ordinary KVM metal without SEV-SNP or TDX.

## Evidence and testing rules

- Test drivers and policies through public crate APIs and the compiled `gantry` binary using private temporary directories.
- Separate mocked protocol tests from live hypervisor proofs. Do not claim a driver boots or isolates packets until verified against the real binary and OS stack.
- Record effective memory, vCPU, network mode, and image digest in receipts rather than echoing unverified requests.
- Never store raw workload secrets, JIT runner configs, or credential environment values in leases, logs, or receipts.
