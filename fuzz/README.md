# Gantry Fuzz Suite

Out-of-workspace `cargo-fuzz` package (`exclude = ["fuzz"]` in the root `Cargo.toml`) so root `Cargo.lock` and `./scripts/deps-budget` remain unaffected.

## Targets

- `guest_protocol_frame`: `gantry-guest-protocol` framed wire decoder/round-tripper and `RpcRequest` / `RpcResponse` JSON decoding.
- `workspace_extract`: confined tar extraction (`extract_workspace_confined`), security-invariant verification (no symlinks, no `.git` / `.mcp.json` components, no setuid/setgid bits), re-packing, and host diffing.
- `vmm_parsers`: Cloud Hypervisor HTTP/1.1 response parser, QEMU QMP greeting/response/reply & `qemu-argv.json` parsers, Cede job/pause inspect JSON parsers, instance marker & forensics provenance JSON validators, and `RunSpec` validation + debug redaction.
- `scaleset_messages`: GitHub Actions Runner Scale Set message envelopes (including UTF-8 BOM), `RunnerScaleSetSession` / `JitRunnerConfig` deserialization & debug redaction, `RunnerScaleSet`, and `GitHubConfigUrl` parsing.

## Usage

List targets:

```bash
cargo +nightly fuzz list
```

Run a target using a scratch corpus directory first so newly discovered inputs are not written into the committed seed corpus:

```bash
mkdir -p "${TMPDIR:-/tmp}/gantry-fuzz-corpus/guest_protocol_frame"
cargo +nightly fuzz run guest_protocol_frame \
  "${TMPDIR:-/tmp}/gantry-fuzz-corpus/guest_protocol_frame" \
  fuzz/corpus/guest_protocol_frame \
  -- -max_total_time=30
```

Replace `guest_protocol_frame` with `workspace_extract`, `vmm_parsers`, or `scaleset_messages`.

## Stable Corpus Replay

Every committed seed under `fuzz/corpus/<target>/` is replayed on stable Rust via integration tests (`fuzz_corpus_replay`) in `gantry-guest-protocol`, `gantry-vm`, and `gantry-scaleset`:

```bash
cargo test --locked --test fuzz_corpus_replay
```

Keep committed corpus files small and strictly free of real credentials or secret-shaped tokens (`gitleaks` scans the repository).
