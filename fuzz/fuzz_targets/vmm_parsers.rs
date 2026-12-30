#![no_main]

use std::sync::OnceLock;

use gantry_daemon::parse_pause_status;
use gantry_vm::{
    RunSpec, parse_cede_job_state, parse_qemu_argv_json, read_qmp_response,
    read_unix_http_response, validate_instance_marker_json, validate_kept_provenance_json,
    validate_qmp_greeting, validate_qmp_reply,
};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncBufReadExt, BufReader};

static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| tokio::runtime::Builder::new_current_thread().build().ok())
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    if let Some(rt) = runtime() {
        rt.block_on(async {
            let mut http_reader = BufReader::new(data);
            let _ = read_unix_http_response(&mut http_reader, "/api/v1/vm.create").await;

            let mut qmp_lines = BufReader::new(data).lines();
            if let Ok(Some(greeting)) = qmp_lines.next_line().await {
                let _ = validate_qmp_greeting(&greeting);
            }
            for _ in 0..2 {
                let Ok(reply) = read_qmp_response(&mut qmp_lines).await else {
                    break;
                };
                let _ = validate_qmp_reply(&reply, "fuzz QMP command");
            }
        });
    }

    let _ = parse_qemu_argv_json(data);
    let _ = validate_instance_marker_json(data);
    let _ = validate_kept_provenance_json(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_qmp_greeting(text);
        let _ = validate_qmp_reply(text, "fuzz direct QMP reply");
        let _ = parse_cede_job_state(text);
        let _ = parse_pause_status(text);
    }

    if let Ok(mut spec) = serde_json::from_slice::<RunSpec>(data) {
        let _ = spec.validate();
        const SENTINEL: &str = "gantry-fuzz-secret-canary-9f8e7d";
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("secret_env_keys"));
        if !data
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes())
        {
            spec.secret_env
                .insert("FUZZ_SECRET".to_owned(), SENTINEL.to_owned());
            let sentinel_dbg = format!("{spec:?}");
            assert!(sentinel_dbg.contains("FUZZ_SECRET"));
            assert!(!sentinel_dbg.contains(SENTINEL));
        }
    }
});
