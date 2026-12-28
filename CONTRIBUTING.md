# Contributing

Describe the behaviour you want to change. Reproduce bugs through the CLI or external crate tests before editing code. Use private temporary state and real hypervisor or OS controls when verifying driver changes.

## Local checks

Run the full local gate before committing or opening a pull request:

```bash
./scripts/check
```

Report the exact commands you ran and what passed, failed, or remained unverified.

## Code and testing rules

- Keep `#![forbid(unsafe_code)]` enabled across all Rust crates.
- Put tests in external `tests/` directories compiled against each crate's public API. Do not add inline `#[cfg(test)]` modules in `src/`.
- Never weaken `clippy`, `cargo deny`, `cargo machete`, or test assertions without a dated reason.
- Never commit secrets, real tokens, or host-specific paths.
- Keep user-facing text plain, concrete, and free of filler.

Before a hypervisor, snapshot, or resource experiment on a shared workstation, name the memory budget, baseline, and stop condition.
