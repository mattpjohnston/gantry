---
name: verify-gantry
description: Verify Gantry's local CLI lease creation, rejection and retry with a private ledger and no VM or daemon.
---

From the repo root, run this Bash block with Cargo and jq. Use only `gantry lease` with the temporary state directory. A zero TTL must fail with usage (2), then a valid retry must return the original reservation.

```bash
(
  set -euo pipefail
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  lease() {
    cargo run --quiet --locked -p gantry-cli -- lease --state-dir "$work/state" "$@" --json
  }

  lease create --owner qa --key build >"$work/first"
  status=0
  lease create --owner qa --key build --ttl-secs 0 >"$work/error" 2>"$work/diag" || status=$?
  test "$status" -eq 2
  grep -q ttl_secs "$work/diag"
  jq -e 'select(.outcome_kind == "usage") | {outcome_kind}' "$work/error"

  lease create --owner qa --key build >"$work/retry"
  lease list --owner qa >"$work/list"
  jq -es '.[0].lease as $l |
    select(.[0].created == true and $l.owner == "qa" and $l.state == "reserved"
      and ($l.lease_id | length) > 0 and .[1].created == false
      and .[1].lease == $l and .[2] == [$l]) |
    {created: .[0].created, retry_created: .[1].created, listed: (.[2] | length)}' \
    "$work/first" "$work/retry" "$work/list"
)
```

Keep only the exit status and printed JSON summaries as evidence. The trap removes the private ledger and raw output on exit.
