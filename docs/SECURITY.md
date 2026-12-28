# Gantry Security & Threat Model

## What Gantry Guarantees

- **Host protection from guest workloads:** Every workload runs inside a KVM or Apple `Virtualization.framework` hardware virtual machine with no read-write host bind mounts and no exposure of host Docker/Podman sockets.
- **Zero-credential guest boundary (`none` and `mediated` modes):** Guests boot with **no network interface** and never receive real provider API keys, GitHub PATs/App keys, or host `.git` directories. Authorized services are mediated over `vsock` by host brokers.
- **No silent LAN / Tailscale / metadata access (`filtered` mode):** Per-VM `nftables` rules enforce strict IPv4 source matching, block RFC1918, CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), loopback, multicast, and host services, and drop IPv6 by default so LAN hosts with global IPv6 addresses are unreachable.
- **Explicit raw disk typing:** Cloud Hypervisor disks declare `"image_type": "Raw"` explicitly and disable untrusted backing chains, preventing qcow2 header host-file-read vulnerabilities.
- **Host-observed evidence separation:** Receipts (`gantry.receipt/v1`) distinguish host-observed facts (limits, timing, QMP screenshots, host-computed workspace diffs extracted via confined roots) from untrusted guest-reported claims (guest exit codes, stdout/stderr).
- **Safe secret handling:** Runner JIT payloads, queue access tokens, and workload `secret_env` values are redacted in `Debug` output, and transport errors strip query strings and URLs (`reqwest::Error::without_url()`).

## Explicit Non-Guarantees & Out-of-Scope Threats

- **Host administrator confidentiality (friend/peer servers):** Ordinary KVM virtualization protects the *host* from the *guest*, not the *guest* from the host's `root` administrator. Without attested confidential computing (SEV-SNP/TDX), assume a remote host owner can read guest RAM/disk and forge job results. **Never** run private proprietary source, release/deploy workflows, signing keys, OIDC jobs, or credential-bearing proxies on a friend's server.
- **Information exfiltration through allowed channels:** A guest in `mediated` mode calling an LLM API or package mirror can still transmit source text over that allowed channel. Describe `mediated` honestly as *"the guest never holds your credentials"*, not *"source cannot leave the VM"*.
- **Shared cache promotion from untrusted runs:** Never promote a cache overlay written by a PR or local agent run into a shared generation, even if tests pass. Only clean host-launched builds of trusted `main` commits publish read-only SHA-256-keyed cache generations.
- **Pre-acquisition filtering alone on GitHub Scale Sets:** GitHub can dispatch `JobAssigned` directly to idle runners in a scale set without `AcquireJobs`. Enforce trust tiers by placing distinct trust levels in **separate scale sets** with default-deny allowlists and `cache-mode: none` on unprivileged peers.
