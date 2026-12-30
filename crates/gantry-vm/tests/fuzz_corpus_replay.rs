use std::error::Error;
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use gantry_vm::{
    CedeJobState, RunSpec, VmError, WorkspaceOptions, compute_host_diff,
    extract_workspace_confined, pack_workspace_tar, parse_cede_job_state, parse_qemu_argv_json,
    read_qmp_response, read_unix_http_response, validate_instance_marker_json,
    validate_kept_provenance_json, validate_qmp_greeting, validate_qmp_reply,
};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, BufReader};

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

fn assert_extracted_invariants(root: &Path, seed_name: &str) -> TestResult {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            assert!(
                !name_bytes.eq_ignore_ascii_case(b".git"),
                "seed {seed_name} extracted .git: {}",
                entry.path().display()
            );
            assert!(
                !name_bytes.eq_ignore_ascii_case(b".mcp.json"),
                "seed {seed_name} extracted .mcp.json: {}",
                entry.path().display()
            );

            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            let file_type = meta.file_type();
            assert!(
                !file_type.is_symlink(),
                "seed {seed_name} extracted symlink: {}",
                path.display()
            );
            assert!(
                file_type.is_file() || file_type.is_dir(),
                "seed {seed_name} extracted special file: {}",
                path.display()
            );
            #[cfg(unix)]
            {
                let mode = meta.permissions().mode();
                assert_eq!(
                    mode & 0o6000,
                    0,
                    "seed {seed_name} leaked setuid/setgid mode {mode:#o} on {}",
                    path.display()
                );
            }
            if file_type.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

#[test]
fn replays_workspace_extract_seed_corpus() -> TestResult {
    let seeds = load_corpus("workspace_extract")?;
    let opts = WorkspaceOptions {
        max_bytes: 256 * 1024,
        max_entries: 128,
        diff_timeout: Duration::from_millis(50),
        compare_modes: true,
        cancelled: None,
    };
    let mut accepted = 0_usize;
    let mut rejected = 0_usize;

    for (name, data) in &seeds {
        let dst = tempdir()?;
        let baseline = tempdir()?;
        if extract_workspace_confined(data, dst.path(), opts).is_ok() {
            accepted += 1;
            assert_extracted_invariants(dst.path(), name)?;
            let _ = pack_workspace_tar(dst.path(), opts);
            let _ = compute_host_diff(baseline.path(), dst.path(), opts);
        } else {
            rejected += 1;
            assert_eq!(
                fs::read_dir(dst.path())?.count(),
                0,
                "rejected seed {name} did not roll back"
            );
        }
    }

    assert!(accepted > 0, "expected valid workspace tar seeds");
    assert!(rejected > 0, "expected rejected workspace tar seeds");
    Ok(())
}

#[tokio::test]
async fn replays_vmm_parsers_seed_corpus() -> TestResult {
    let seeds = load_corpus("vmm_parsers")?;
    let mut http_ok = 0_usize;
    let mut qmp_greeting_ok = 0_usize;
    let mut qmp_reply_ok = 0_usize;
    let mut argv_ok = 0_usize;
    let mut cede_stopped = 0_usize;
    let mut marker_ok = 0_usize;
    let mut provenance_ok = 0_usize;
    let mut run_spec_ok = 0_usize;

    for (name, data) in &seeds {
        let mut http_reader = BufReader::new(data.as_slice());
        if read_unix_http_response(&mut http_reader, "/api/v1/vm.create")
            .await
            .is_ok()
        {
            http_ok += 1;
        }

        let mut qmp_lines = BufReader::new(data.as_slice()).lines();
        if let Ok(Some(greeting)) = qmp_lines.next_line().await
            && validate_qmp_greeting(&greeting).is_ok()
        {
            qmp_greeting_ok += 1;
        }
        for _ in 0..2 {
            let Ok(reply) = read_qmp_response(&mut qmp_lines).await else {
                break;
            };
            if validate_qmp_reply(&reply, "replay QMP command").is_ok() {
                qmp_reply_ok += 1;
            }
        }

        if parse_qemu_argv_json(data).is_ok() {
            argv_ok += 1;
        }
        if validate_instance_marker_json(data).is_ok() {
            marker_ok += 1;
        }
        if validate_kept_provenance_json(data).is_ok() {
            provenance_ok += 1;
        }
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = validate_qmp_greeting(text);
            let _ = validate_qmp_reply(text, "replay direct QMP");
            if matches!(parse_cede_job_state(text), Ok(CedeJobState::Stopped)) {
                cede_stopped += 1;
            }
        }
        if let Ok(spec) = serde_json::from_slice::<RunSpec>(data) {
            if spec.validate().is_ok() {
                run_spec_ok += 1;
            }
            let dbg = format!("{spec:?}");
            assert!(
                dbg.contains("secret_env_keys"),
                "RunSpec Debug missing secret_env_keys for seed {name}"
            );
            assert!(
                dbg.contains("DEMO_VAR") && !dbg.contains("canary"),
                "RunSpec Debug leaked secret_env value for seed {name}: {dbg}"
            );
        }
    }

    assert!(http_ok > 0, "expected valid HTTP response seed");
    assert!(qmp_greeting_ok > 0, "expected valid QMP greeting seed");
    assert!(qmp_reply_ok > 0, "expected valid QMP reply seed");
    assert!(argv_ok > 0, "expected valid qemu-argv.json seed");
    assert!(cede_stopped > 0, "expected valid stopped cede inspect seed");
    assert!(marker_ok > 0, "expected valid instance marker seed");
    assert!(provenance_ok > 0, "expected valid kept provenance seed");
    assert!(run_spec_ok > 0, "expected valid RunSpec seed");
    Ok(())
}

#[tokio::test]
async fn unix_http_response_bounds_headers_lines_and_status() -> TestResult {
    let mut ok_204 = BufReader::new(&b"HTTP/1.1 204 No Content\r\n\r\n"[..]);
    read_unix_http_response(&mut ok_204, "/api/v1/vm.boot").await?;

    let mut err_400 =
        BufReader::new(&b"HTTP/1.1 400 Bad Request\r\nContent-Length: 10\r\n\r\nbad-config"[..]);
    let err = read_unix_http_response(&mut err_400, "/api/v1/vm.create").await;
    assert!(
        matches!(
            &err,
            Err(VmError::ControlProtocol(msg)) if msg.contains("400") && msg.contains("bad-config")
        ),
        "{err:?}"
    );

    let mut at_limit = String::from("HTTP/1.1 204 No Content\r\n");
    for i in 0..128 {
        writeln!(at_limit, "X-H-{i}: val\r")?;
    }
    at_limit.push_str("\r\n");
    let mut at_limit_reader = BufReader::new(at_limit.as_bytes());
    read_unix_http_response(&mut at_limit_reader, "/api/v1/vm.boot").await?;

    let mut over_limit = String::from("HTTP/1.1 204 No Content\r\n");
    for i in 0..129 {
        writeln!(over_limit, "X-H-{i}: val\r")?;
    }
    over_limit.push_str("\r\n");
    let mut over_limit_reader = BufReader::new(over_limit.as_bytes());
    let over_err = read_unix_http_response(&mut over_limit_reader, "/api/v1/vm.boot").await;
    assert!(
        matches!(&over_err, Err(VmError::ControlProtocol(msg)) if msg.contains("128")),
        "{over_err:?}"
    );

    let mut overlong_line = String::from("HTTP/1.1 200 OK\r\nX-Big: ");
    overlong_line.push_str(&"a".repeat(9_000));
    overlong_line.push_str("\r\n\r\n");
    let mut overlong_reader = BufReader::new(overlong_line.as_bytes());
    assert!(matches!(
        read_unix_http_response(&mut overlong_reader, "/api/v1/vm.boot").await,
        Err(VmError::ControlProtocol(_))
    ));

    let mut empty = BufReader::new(&b""[..]);
    assert!(matches!(
        read_unix_http_response(&mut empty, "/api/v1/vm.boot").await,
        Err(VmError::ControlProtocol(_))
    ));

    let mut bogus_len =
        BufReader::new(&b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\nhi"[..]);
    assert!(matches!(
        read_unix_http_response(&mut bogus_len, "/api/v1/vm.boot").await,
        Err(VmError::Io { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn qmp_parsers_and_qemu_argv_regressions() -> TestResult {
    validate_qmp_greeting(r#"{"QMP":{"version":{"qemu":{"major":10}}}}"#)?;
    assert!(matches!(
        validate_qmp_greeting(r#"{"not":"qmp"}"#),
        Err(VmError::ControlProtocol(_))
    ));

    let transcript = concat!(
        r#"{"event":"RESUME"}"#,
        "\r\n",
        r#"{"event":"NIC_RX_FILTER_CHANGED"}"#,
        "\r\n",
        r#"{"return":{}}"#,
        "\r\n"
    );
    let mut lines = BufReader::new(transcript.as_bytes()).lines();
    let reply = read_qmp_response(&mut lines).await?;
    assert_eq!(reply, r#"{"return":{}}"#);
    validate_qmp_reply(&reply, "qmp_capabilities failed")?;

    let err_reply = validate_qmp_reply(
        r#"{"error":{"class":"GenericError","desc":"denied"}}"#,
        "QMP command failed",
    );
    assert!(
        matches!(&err_reply, Err(VmError::ControlProtocol(msg)) if msg.contains("QMP command failed")),
        "{err_reply:?}"
    );

    let mut flood = String::new();
    for _ in 0..33 {
        flood.push_str("{\"event\":\"RESUME\"}\r\n");
    }
    let mut flood_lines = BufReader::new(flood.as_bytes()).lines();
    assert!(matches!(
        read_qmp_response(&mut flood_lines).await,
        Err(VmError::ControlProtocol(_))
    ));

    let mut eof_lines = BufReader::new(&b""[..]).lines();
    assert!(matches!(
        read_qmp_response(&mut eof_lines).await,
        Err(VmError::ControlProtocol(_))
    ));

    let argv = parse_qemu_argv_json(br#"["-name","vm-1","-nodefaults"]"#)?;
    assert_eq!(argv, vec!["-name", "vm-1", "-nodefaults"]);
    assert!(matches!(
        parse_qemu_argv_json(b"{}"),
        Err(VmError::ControlProtocol(_))
    ));
    Ok(())
}

#[test]
fn cede_job_state_marker_and_provenance_parsers() -> TestResult {
    let stopped = r#"{"view":{"state":"completed","stale":false},"outcome":{"kind":"exited"}}"#;
    assert_eq!(parse_cede_job_state(stopped)?, CedeJobState::Stopped);

    let never = r#"{"view":{"state":"deferred","stale":false},"outcome":{"kind":"deferred"}}"#;
    assert!(matches!(
        parse_cede_job_state(never)?,
        CedeJobState::NeverStarted(_)
    ));

    let live = r#"{"view":{"state":"running","stale":false},"outcome":{"kind":""}}"#;
    assert!(matches!(parse_cede_job_state(live)?, CedeJobState::Live(_)));

    let stale = r#"{"view":{"state":"completed","stale":true},"outcome":{"kind":"exited"}}"#;
    assert!(matches!(
        parse_cede_job_state(stale)?,
        CedeJobState::Unknown(_)
    ));
    assert!(matches!(
        parse_cede_job_state("not-json"),
        Err(VmError::ControlProtocol(_))
    ));

    let marker = br#"{"instance_id":"i1","boot_id":"b1","pid":42,"pid_start_ticks":99,"aux_pid":null,"aux_pid_start_ticks":null,"launch_mode":"direct"}"#;
    validate_instance_marker_json(marker)?;
    assert!(matches!(
        validate_instance_marker_json(br#"{"pid":"not-a-number"}"#),
        Err(VmError::ControlProtocol(_))
    ));
    assert!(matches!(
        validate_instance_marker_json(br#"{"launch_mode":"invalid"}"#),
        Err(VmError::ControlProtocol(_))
    ));

    let provenance = br#"{"instance_id":"i1","boot_id":"b1","disk_name":"rootfs.raw","source_disk_dev":1,"source_disk_ino":2,"kept_disk_dev":1,"kept_disk_ino":3,"kept_disk_len":4096}"#;
    validate_kept_provenance_json(provenance)?;
    assert!(matches!(
        validate_kept_provenance_json(b"{}"),
        Err(VmError::ControlProtocol(_))
    ));
    assert!(matches!(
        validate_kept_provenance_json(b"{"),
        Err(VmError::ControlProtocol(_))
    ));
    Ok(())
}
