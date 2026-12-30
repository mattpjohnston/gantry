use std::error::Error;
use std::fs;
use std::path::Path;

use gantry_scaleset::{
    GitHubConfigUrl, JitRunnerConfig, RunnerScaleSet, RunnerScaleSetSession, ScaleSetError,
    parse_scale_set_message,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn load_corpus(target: &str) -> TestResult<Vec<(String, Vec<u8>)>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    assert!(dir.is_dir(), "missing corpus directory: {}", dir.display());

    let mut seeds = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            seeds.push((name, fs::read(entry.path())?));
        }
    }
    seeds.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(
        !seeds.is_empty(),
        "corpus directory is empty: {}",
        dir.display()
    );
    Ok(seeds)
}

#[test]
fn replays_scaleset_messages_seed_corpus() -> TestResult {
    let seeds = load_corpus("scaleset_messages")?;
    let mut messages_ok = 0_usize;
    let mut messages_err = 0_usize;
    let mut sessions_ok = 0_usize;
    let mut jit_ok = 0_usize;
    let mut scale_sets_ok = 0_usize;
    let mut urls_ok = 0_usize;

    for (name, data) in &seeds {
        match parse_scale_set_message(data) {
            Ok(_) => messages_ok += 1,
            Err(_) => messages_err += 1,
        }
        if let Ok(session) = serde_json::from_slice::<RunnerScaleSetSession>(data) {
            sessions_ok += 1;
            let dbg = format!("{session:?}");
            assert!(
                dbg.contains("[REDACTED]"),
                "RunnerScaleSetSession Debug was not redacted for seed {name}"
            );
            assert!(
                !dbg.contains("canary") && !dbg.contains("pipelines.example.invalid"),
                "RunnerScaleSetSession Debug leaked secret/url for seed {name}: {dbg}"
            );
        }
        if let Ok(jit) = serde_json::from_slice::<JitRunnerConfig>(data) {
            jit_ok += 1;
            let dbg = format!("{jit:?}");
            assert!(
                dbg.contains("[REDACTED]"),
                "JitRunnerConfig Debug was not redacted for seed {name}"
            );
            assert!(
                !dbg.contains("canary"),
                "JitRunnerConfig Debug leaked encoded_jit_config for seed {name}: {dbg}"
            );
        }
        if serde_json::from_slice::<RunnerScaleSet>(data).is_ok() {
            scale_sets_ok += 1;
        }
        if let Ok(text) = std::str::from_utf8(data) {
            if GitHubConfigUrl::parse(text).is_ok() {
                urls_ok += 1;
            }
            let _ = GitHubConfigUrl::from_repo_slug(text);
        }
    }

    assert!(messages_ok > 0, "expected valid scale-set message seeds");
    assert!(messages_err > 0, "expected invalid scale-set message seeds");
    assert!(sessions_ok > 0, "expected valid session seeds");
    assert!(jit_ok > 0, "expected valid JIT config seeds");
    assert!(scale_sets_ok > 0, "expected valid RunnerScaleSet seeds");
    assert!(urls_ok > 0, "expected valid GitHubConfigUrl seeds");
    Ok(())
}

#[test]
fn parse_scale_set_message_handles_bom_and_rejects_malformed_json() -> TestResult {
    let items = serde_json::to_string(&serde_json::json!([
        {"messageType": "JobAvailable", "runnerRequestId": 1},
        {"messageType": "JobAssigned", "runnerRequestId": 2},
        {"messageType": "JobStarted", "runnerRequestId": 3, "runnerId": 9, "runnerName": "r-9"},
        {"messageType": "JobCompleted", "runnerRequestId": 4, "runnerId": 9, "runnerName": "r-9", "result": "succeeded"},
        {"messageType": "Ignored", "runnerRequestId": 5}
    ]))?;
    let payload = serde_json::to_vec(&serde_json::json!({
        "messageId": 99,
        "body": items
    }))?;
    let mut with_bom = vec![0xEF, 0xBB, 0xBF];
    with_bom.extend_from_slice(&payload);

    let msg = parse_scale_set_message(&with_bom)?;
    assert_eq!(msg.message_id, 99);
    assert_eq!(msg.jobs_available.len(), 1);
    assert_eq!(msg.jobs_assigned.len(), 1);
    assert_eq!(msg.jobs_started.len(), 1);
    assert_eq!(msg.jobs_completed.len(), 1);

    assert!(matches!(
        parse_scale_set_message(b"{"),
        Err(ScaleSetError::Decode { endpoint, .. }) if endpoint == "messageQueueUrl"
    ));
    assert!(matches!(
        parse_scale_set_message(br#"{"messageId":1,"body":"{"}"#),
        Err(ScaleSetError::Decode { endpoint, .. }) if endpoint == "messageQueueUrl"
    ));
    Ok(())
}
