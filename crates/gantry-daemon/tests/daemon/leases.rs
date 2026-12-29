use gantry_daemon::{CedePauseStatus, parse_pause_status};
use gantry_vm::{GantryExitCode, LeaseState};
use serde_json::json;

use crate::support::{Host, OWNER, TestResult};

#[tokio::test]
async fn an_idempotency_key_returns_the_same_lease() -> TestResult {
    let host = Host::start().await?;
    let key = json!({"idempotency_key": "k"});
    let (first, second) = tokio::join!(host.create(key.clone()), host.create(key.clone()));
    let (first, second) = (first?, second?);
    assert_eq!(first.0.lease_id, second.0.lease_id);
    assert!(first.1 != second.1, "exactly one request creates the lease");
    assert_eq!(host.create(key).await?.0.state, LeaseState::Ready);

    let resized = json!({"type": "create_lease", "owner": OWNER, "os": "linux",
        "boot": crate::support::boot(), "vcpus": 2, "memory_mib": 64, "ttl_secs": 600,
        "idle_timeout_secs": 300, "idempotency_key": "k"});
    assert_eq!(
        host.refused(resized).await?.exit_code,
        GantryExitCode::Usage
    );
    let other = host
        .create(json!({"idempotency_key": "k", "owner": "run-2"}))
        .await?;
    assert!(other.1);
    Ok(())
}

#[test]
fn pause_reports_never_mistake_a_killed_or_past_job_for_a_paused_one() {
    let killed = r#"{"view": {"stale": false, "guard": {"stopped": true, "pause_count": 2,
        "pause_total_ms": 700}}}"#;
    let status = parse_pause_status(killed);
    assert_eq!(
        (status.paused, status.pause_count, status.pause_total_ms),
        (false, 2, 700)
    );
    assert!(!parse_pause_status(r#"{"view": {"stale": true, "paused": true}}"#).paused);
    for garbage in [
        "",
        "[]",
        "null",
        r#"{"view": 3}"#,
        r#"{"guard": {"pause_count": -1}}"#,
    ] {
        assert_eq!(parse_pause_status(garbage), CedePauseStatus::default());
    }
}
