#![no_main]

use gantry_scaleset::{
    GitHubConfigUrl, JitRunnerConfig, RunnerScaleSet, RunnerScaleSetSession,
    parse_scale_set_message,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_scale_set_message(data, "https://pipelines.example.invalid/messages");

    if let Ok(session) = serde_json::from_slice::<RunnerScaleSetSession>(data) {
        assert!(format!("{session:?}").contains("[REDACTED]"));
    }

    if let Ok(jit) = serde_json::from_slice::<JitRunnerConfig>(data) {
        assert!(format!("{jit:?}").contains("[REDACTED]"));
    }

    let _ = serde_json::from_slice::<RunnerScaleSet>(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = GitHubConfigUrl::parse(text);
        let _ = GitHubConfigUrl::from_repo_slug(text);
    }
});
