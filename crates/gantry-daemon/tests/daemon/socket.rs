use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use gantry_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse, MAX_MESSAGE_BYTES, SCHEMA_V1, read_message,
    write_message,
};
use gantry_policy::AdmissionMode;
use gantry_vm::{
    GantryExitCode, TerminateOutcome, read_linux_pid_start_ticks, terminate_verified_pid,
};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::process::Command;

use crate::support::{Host, TestResult, eventually, sh, spec};

#[tokio::test]
async fn the_socket_is_private_and_belongs_to_one_daemon() -> TestResult {
    let host = Host::start().await?;
    let socket = host.config.state_dir.join("gantryd.sock");
    let mode = |path| fs::metadata(path).map(|meta| meta.permissions().mode() & 0o777);
    assert_eq!(
        (mode(&socket)?, mode(&host.config.state_dir)?),
        (0o600, 0o700)
    );

    let (dir, config) = (Arc::clone(&host.dir), host.config.clone());
    let (backend, guest) = (Arc::clone(&host.backend), Arc::clone(&host.guest));
    let second = Host::serve(dir, config, backend, guest).await;
    let message = second
        .err()
        .ok_or("two daemons share a state directory")?
        .to_string();
    assert!(message.contains("another gantryd"), "{message}");
    assert!(matches!(
        host.request(json!({"type": "ping"})).await?,
        DaemonResponse::Pong { .. }
    ));

    let mut config = host.config.clone();
    config.state_dir = host.path("shared");
    fs::create_dir(&config.state_dir)?;
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o755))?;
    let (backend, guest) = (Arc::clone(&host.backend), Arc::clone(&host.guest));
    let refused = Host::serve(Arc::clone(&host.dir), config, backend, guest).await;
    let message = refused
        .err()
        .ok_or("accepted a shared directory")?
        .to_string();
    assert!(message.contains("chmod 700"), "{message}");
    Ok(())
}

#[tokio::test]
async fn malformed_requests_get_a_usage_error() -> TestResult {
    let host = Host::start().await?;
    let socket = host.config.state_dir.join("gantryd.sock");
    let read = async |mut stream: UnixStream| -> TestResult<DaemonResponse> {
        Ok(read_message(&mut stream, Some(Duration::from_secs(5))).await?)
    };
    for request in [
        json!({"type": "nonsense"}),
        json!({"type": "list_leases", "ownr": "x"}),
        json!({"type": "tcp_forward", "lease_id": "l", "owner": "o", "guest_port": 0}),
        json!([]),
    ] {
        let mut stream = UnixStream::connect(&socket).await?;
        write_message(&mut stream, &request).await?;
        let DaemonResponse::Error(err) = read(stream).await? else {
            return Err(format!("accepted {request}").into());
        };
        assert_eq!(err.exit_code, GantryExitCode::Usage);
    }
    let mut stream = UnixStream::connect(&socket).await?;
    stream
        .write_all(&(MAX_MESSAGE_BYTES + 1).to_be_bytes())
        .await?;
    assert!(matches!(read(stream).await?, DaemonResponse::Error(_)));

    let absent = json!({"type": "destroy_lease", "lease_id": "l_none", "owner": "o"});
    assert_eq!(host.refused(absent).await?.exit_code, GantryExitCode::Usage);
    let traversal = json!({"type": "inspect_lease", "lease_id": "../../etc/passwd"});
    assert_eq!(
        host.refused(traversal).await?.exit_code,
        GantryExitCode::Usage
    );
    Ok(())
}

#[test]
fn debug_output_of_requests_has_no_secret_values() -> TestResult {
    let secret = json!({"KEY": "hunter2"});
    let on_lease = |kind: &str| json!({"type": kind, "lease_id": "l", "owner": "o", "argv": ["x"], "secret_env": secret});
    let mut exec = on_lease("exec");
    exec["timeout_secs"] = json!(1);
    let run = json!({"type": "run", "spec": spec(json!([sh("x")]), json!({"secret_env": secret}))});
    for request in [exec, on_lease("gui_launch"), run] {
        let parsed: DaemonRequest = serde_json::from_value(request)?;
        let debug = format!("{parsed:?}");
        assert!(
            debug.contains("KEY") && !debug.contains("hunter2"),
            "{debug}"
        );
        // It is still sent.
        assert!(serde_json::to_string(&parsed)?.contains("hunter2"));
    }
    Ok(())
}

#[tokio::test]
async fn the_gantryd_binary_serves_until_it_is_told_to_stop() -> TestResult {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");
    let socket = dir.path().join("private/d.sock");
    for by_signal in [true, false] {
        let mut daemon = Command::new(env!("CARGO_BIN_EXE_gantryd"))
            .arg("--state-dir")
            .arg(&state)
            .arg("--socket")
            .arg(&socket)
            .args(["--cede-bin", "/no/cede/here"])
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        eventually("gantryd listens", || Ok(socket.exists())).await?;
        let client = DaemonClient::new(&socket);
        let DaemonResponse::Pong {
            schema, admission, ..
        } = client.request(&DaemonRequest::Ping).await?
        else {
            return Err("unexpected response".into());
        };
        assert_eq!(
            (schema.as_str(), admission),
            (SCHEMA_V1, AdmissionMode::FallbackHost)
        );
        if by_signal {
            let pid = daemon.id().ok_or("gantryd exited")?;
            // `SIGTERM`. If it took a `SIGKILL`, the status below shows that.
            let outcome = terminate_verified_pid(pid, read_linux_pid_start_ticks(pid)).await;
            assert_eq!(outcome, TerminateOutcome::Terminated);
        } else {
            client.request(&DaemonRequest::Shutdown).await?;
        }
        let status = tokio::time::timeout(Duration::from_secs(10), daemon.wait()).await??;
        assert!(status.success() && !socket.exists(), "{status}");
    }
    let missing = Command::new(env!("CARGO_BIN_EXE_gantryd"))
        .args(["--config", "/no/such/file"])
        .output()
        .await?;
    assert_eq!(missing.status.code(), Some(2));
    Ok(())
}
