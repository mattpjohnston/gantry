# Gantry Security & Threat Model

## What Gantry Guarantees Today (Milestone 1)

- **Host protection from guest workloads:** Every workload runs inside a KVM hardware virtual machine (Linux Cloud Hypervisor or Windows 11 QEMU `q35` + OVMF Secure Boot + `swtpm`; Apple `Virtualization.framework` in M2) with no read-write host bind mounts and no exposure of host Docker/Podman sockets.
- **Zero-NIC default (`none` and `mediated` modes):** Guests boot with **no network interface** (`eth0` absent) and confined workspace exports strip host `.git` and `.mcp.json`. Gantry never injects host provider API keys or GitHub PATs automatically. Values explicitly supplied via `secret_env` or `--secret-env-from-env` **do** enter the guest process environment and are redacted from host logs, debug output, and receipts. Host credential-mediating `vsock` brokers (so real credentials never enter the guest) are planned for Milestone 3 (`#21`).
- **Per-VM `nftables` ruleset generator (`filtered` mode):** M1 ships the IPv4-only ruleset generator (`gantry firewall preview`) dropping all IPv6 unconditionally and blocking RFC1918, CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), loopback, multicast, and host services. Live `filtered` enforcement is **not** shipped yet: `gantryd` rejects `NetworkSpec::Filtered` with exit `77` until Milestone 4 enforcement lands.
- **Explicit raw disk typing:** Cloud Hypervisor disks declare `"image_type": "Raw"` explicitly and disable untrusted backing chains, preventing `qcow2` header host-file-read vulnerabilities.
- **Host-observed evidence separation:** Receipts (`gantry.receipt/v1`) distinguish host-observed facts (limits, timing, QMP screenshots, host-computed workspace diffs extracted via confined roots) from untrusted guest-reported claims (guest exit codes, stdout/stderr).
- **Safe teardown & secret handling:** Process termination uses verified `pidfd` / Cede job handles (never blind numeric PID kills). Runner JIT payloads, queue access tokens, and workload `secret_env` values are redacted in `Debug` output, and transport errors strip query strings and URLs (`reqwest::Error::without_url()`).
- **Content-addressed template verification:** `gantry template verify` rehashes every file listed in a template's `manifest.json` against its SHA-256 digests through descriptor-relative confined nonblocking opens (closing the manifest-assertion gap in `#18`).
- **SSH & TCP-forwarder defense in depth:**
  - `gantry-guest-agent`'s `TcpForward` connects strictly to `127.0.0.1:<port>` with no name resolution and verifies `peer_addr().ip().is_loopback()`.
  - `gantry vm ssh-config` emits hardened OpenSSH client stanzas (`ForwardAgent no`, `ClearAllForwardings yes`, `IdentitiesOnly yes`, `IdentityAgent none`, `ForwardX11 no`, `PermitLocalCommand no`, `Tunnel no`, dedicated `known_hosts.vms`) with strict validation and quoting.
  - `scripts/images/prepare-linux-template.sh` installs `/etc/ssh/sshd_config.d/00-gantry-hardening.conf` (IPv4 `127.0.0.1:22`, forwarding disabled), ensures `Include` precedes active directives, overrides `ssh.socket`/`sshd.socket` to `127.0.0.1:22`, and verifies the effective policy with `sshd -T`. `scripts/images/windows-install-agent.ps1` prepends a managed hardening block to `%ProgramData%\ssh\sshd_config`, comments out other `ListenAddress` lines, and validates with `sshd.exe -t`. Existing templates and host `~/.ssh/config` files must be rebuilt/updated to pick up these settings.

## Planned Hardening & Defense-in-Depth Controls (Post-M1 / M2–M4)

These controls are approved on the roadmap ([gantry#19](https://github.com/mattpjohnston/gantry/issues/19), [gantry#20](https://github.com/mattpjohnston/gantry/issues/20), [gantry#21](https://github.com/mattpjohnston/gantry/issues/21)) and are **not yet shipped guarantees** until implemented and verified:

- **Host extraction, integrity & crash containment (Post-M1, `#19`):**
  - Audit `workspace.rs` against `openat2(RESOLVE_BENEATH)`, stripping setuid/setgid bits on extraction, and capping decoded/decompressed bytes against gzip/archive bombs.
  - Out-of-workspace `cargo-fuzz` targets over `gantry-guest-protocol`, `workspace.rs`, VMM JSON parsers, and `gantry-scaleset`, plus per-lease `panic = "unwind"` containment in `gantryd` so one bad guest frame cannot abort sibling leases.
- **Pre-VMM disk header validation & protocol framing resilience (M2, `#20`):**
  - Validate disk headers before invoking QEMU for any resumed/external overlays, enforce strictly in-band EOF (no reliance on `vsock` half-close), and skip-and-resync on oversized frames.
- **Mediated secret-placeholder & SSRF rules (M3, `#21`):**
  - Substitute placeholders inside `Authorization: Basic` (base64 decode `user:pass`, substitute for allowed hosts only, re-encode); keep query-string replacement opt-in (`false` by default).
  - Return actionable fail-closed `403` errors naming unknown secret placeholders and listing available secret *names* (never values), keeping secret host scopes orthogonal to general egress allowlists.
  - Canonicalize IPv6-embedded IPv4 addresses before allowlist/block checks: NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`, server and client), and IPv4-mapped/compatible IPv6.
- **Remote `stdio` path isolation & unprivileged userspace egress evaluation (M4, `#21`):**
  - Remote `gantry daemon stdio` daemons must strictly refuse local host paths instead of resolving them on the wrong machine.
  - Evaluate unprivileged userspace egress (`smoltcp` + `synthetic` DNS + HTTP/TLS/`--tcp-map`/exec-only Git-over-SSH proxy) to eliminate DNS tunneling and `CAP_NET_ADMIN` firewall drift while keeping NIC-less `none`/`mediated` as the default.

## Explicit Non-Guarantees & Out-of-Scope Threats

- **Host administrator confidentiality (friend/peer servers):** Ordinary KVM virtualization protects the *host* from the *guest*, not the *guest* from the host's `root` administrator. Without attested confidential computing (SEV-SNP/TDX), assume a remote host owner can read guest RAM/disk and forge job results. **Never** run private proprietary source, release/deploy workflows, signing keys, OIDC jobs, or credential-bearing proxies on a friend's server.
- **Information exfiltration through allowed channels:** Once Milestone 3 host `vsock` brokers are enabled, a guest in `mediated` mode calling an LLM API or package mirror can still transmit source text over that allowed channel. Describe `mediated` honestly as *"the guest never holds your credentials"* (once M3 brokers replace explicit `secret_env`), not *"source cannot leave the VM"*.
- **Shared cache promotion from untrusted runs:** Never promote a cache overlay written by a PR or local agent run into a shared generation, even if tests pass. Only clean host-launched builds of trusted `main` commits publish read-only SHA-256-keyed cache generations.
- **Pre-acquisition filtering alone on GitHub Scale Sets:** GitHub can dispatch `JobAssigned` directly to idle runners in a scale set without `AcquireJobs`. Enforce trust tiers by placing distinct trust levels in **separate scale sets** with default-deny allowlists and `cache-mode: none` on unprivileged peers.
