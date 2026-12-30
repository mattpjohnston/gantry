#![no_main]

use gantry_scaleset::{
    GitHubConfigUrl, JitRunnerConfig, RunnerScaleSet, RunnerScaleSetSession,
    parse_scale_set_message,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_scale_set_message(data);

    const SENTINEL: &str = "gantry-fuzz-secret-canary-9f8e7d";

    if let Ok(mut session) = serde_json::from_slice::<RunnerScaleSetSession>(data) {
        let dbg = format!("{session:?}");
        assert!(dbg.contains("[REDACTED]"));
        if !data
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes())
        {
            session.message_queue_url = format!("https://{SENTINEL}.invalid/{SENTINEL}");
            session.message_queue_access_token = SENTINEL.to_owned();
            assert!(!format!("{session:?}").contains(SENTINEL));
        }
    }

    if let Ok(mut jit) = serde_json::from_slice::<JitRunnerConfig>(data) {
        let dbg = format!("{jit:?}");
        assert!(dbg.contains("[REDACTED]"));
        if !data
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes())
        {
            jit.encoded_jit_config = SENTINEL.to_owned();
            assert!(!format!("{jit:?}").contains(SENTINEL));
        }
    }

    let _ = serde_json::from_slice::<RunnerScaleSet>(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = GitHubConfigUrl::parse(text);
        let _ = GitHubConfigUrl::from_repo_slug(text);
    }
});
