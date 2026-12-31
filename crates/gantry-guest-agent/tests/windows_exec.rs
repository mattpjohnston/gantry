#![cfg(windows)]
#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use gantry_guest_agent::{AgentServer, ShutdownHook};
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, ExecSession, FrameKind, GuestClient, SecretEnv, StreamEvent,
};
use std::{collections::BTreeMap, io, time::Duration};
use tokio::{io::duplex, time::timeout};
use win_custody::{Process, ProcessAccess, WaitOutcome};

const LIMIT: Duration = Duration::from_secs(10);

struct Power;

#[async_trait]
impl ShutdownHook for Power {
    async fn shutdown(&self, _: bool) -> io::Result<()> {
        Ok(())
    }
}

fn powershell(script: &str, timeout_ms: u64) -> AgentRequest {
    AgentRequest::ExecStart {
        argv: [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ]
        .map(String::from)
        .into(),
        cwd: None,
        env: BTreeMap::new(),
        secret_env: SecretEnv::default(),
        timeout_ms,
        session: ExecSession::Headless,
        max_output_bytes: 4096,
    }
}

#[tokio::test]
async fn exec_streams_all_three_pipes_and_reports_exit_code() -> Result<()> {
    let (host, guest) = duplex(4096);
    tokio::spawn(async move { AgentServer::new(Power).serve(guest).await });
    let request = powershell(
        "[Console]::Out.Write([Console]::In.ReadToEnd()); [Console]::Error.Write('err'); exit 7",
        10_000,
    );
    let reply = GuestClient::new(host).call(request, LIMIT).await?;
    let mut stream = reply.stream.context("exec did not open")?;
    assert_eq!(stream.input.send(b"hello").await?, 5);
    stream.input.close().await?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    loop {
        match timeout(LIMIT, stream.output.recv()).await?? {
            StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStdout => {
                out.extend(frame.payload);
            }
            StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStderr => {
                err.extend(frame.payload);
            }
            StreamEvent::Finished(AgentResponse::ExecExit {
                code: Some(7),
                timed_out: false,
                ..
            }) => break,
            event => bail!("unexpected exec event {event:?}"),
        }
    }
    assert_eq!(out, b"hello");
    assert_eq!(err, b"err");
    Ok(())
}

#[tokio::test]
async fn exec_kills_descendants_on_cancel_timeout_and_disconnect() -> Result<()> {
    // Hold a process handle across teardown so PID reuse cannot fool the check.
    let script = r"
        $child = Start-Process powershell.exe -ArgumentList '-NoProfile -Command Start-Sleep 30' -NoNewWindow -PassThru
        [Console]::WriteLine($child.Id)
        $child.WaitForExit()
    ";
    for action in ["cancel", "timeout", "disconnect"] {
        let (host, mut link) = duplex(4096);
        let (mut wire, guest) = duplex(4096);
        let transport =
            tokio::spawn(async move { tokio::io::copy_bidirectional(&mut link, &mut wire).await });
        let agent = tokio::spawn(async move { AgentServer::new(Power).serve(guest).await });
        let deadline = if action == "timeout" { 5000 } else { 30_000 };
        let reply = GuestClient::new(host)
            .call(powershell(script, deadline), LIMIT)
            .await?;
        let mut stream = reply.stream.context("exec did not open")?;
        let mut pid_bytes = Vec::new();
        while !pid_bytes.contains(&b'\n') {
            match timeout(LIMIT, stream.output.recv()).await?? {
                StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStdout => {
                    pid_bytes.extend(frame.payload);
                }
                event => bail!("missing child PID on {action}: {event:?}"),
            }
        }
        let pid = std::str::from_utf8(&pid_bytes)?.trim().parse()?;
        let child = Process::open(pid, ProcessAccess::Terminate)?;
        if action == "disconnect" {
            transport.abort();
            timeout(LIMIT, agent).await???;
        } else {
            if action == "cancel" {
                stream.input.cancel(LIMIT).await?;
            }
            let event = timeout(LIMIT, stream.output.recv()).await??;
            let StreamEvent::Finished(AgentResponse::ExecExit {
                code, timed_out, ..
            }) = event
            else {
                bail!("unexpected {action} event {event:?}");
            };
            assert_eq!(timed_out, action == "timeout");
            assert_eq!(code, Some(1), "exit code after {action}");
        }
        if child.wait(Some(Duration::from_secs(2)))? != WaitOutcome::Signaled {
            child.terminate(1)?;
            bail!("descendant survived {action}");
        }
    }
    Ok(())
}

fn batch_request(script: &str, cwd: &std::path::Path, params: &[&str]) -> AgentRequest {
    let mut argv = vec![script.to_owned()];
    argv.extend(params.iter().map(|s| (*s).to_owned()));
    AgentRequest::ExecStart {
        argv,
        cwd: Some(cwd.to_string_lossy().into_owned()),
        env: BTreeMap::new(),
        secret_env: SecretEnv::default(),
        timeout_ms: 10_000,
        session: ExecSession::Headless,
        max_output_bytes: 4096,
    }
}

async fn run_batch_stdout(client: &GuestClient, request: AgentRequest) -> Result<String> {
    let reply = client.call(request, LIMIT).await?;
    let mut stream = reply.stream.context("batch exec did not open")?;
    let mut out = Vec::new();
    loop {
        match timeout(LIMIT, stream.output.recv()).await?? {
            StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStdout => {
                out.extend(frame.payload);
            }
            StreamEvent::Data(frame) if frame.kind == FrameKind::ExecStderr => {}
            StreamEvent::Finished(AgentResponse::ExecExit {
                code: Some(0),
                timed_out: false,
                ..
            }) => return Ok(String::from_utf8(out)?),
            event => bail!("unexpected safe batch exec event {event:?}"),
        }
    }
}

async fn assert_batch_rejected(
    client: &GuestClient,
    request: AgentRequest,
    label: &str,
) -> Result<()> {
    use gantry_guest_protocol::ProtocolErrorCode;

    let reply = client.call(request, LIMIT).await?;
    let body = if let Some(mut stream) = reply.stream {
        match timeout(LIMIT, stream.output.recv()).await?? {
            StreamEvent::Finished(body) => body,
            event => bail!("expected ErrorReply for {label}, got {event:?}"),
        }
    } else {
        reply.body
    };
    match body {
        AgentResponse::ErrorReply {
            code: ProtocolErrorCode::InvalidRequest | ProtocolErrorCode::Internal,
            ..
        } => Ok(()),
        other => bail!("expected InvalidRequest/Internal for {label}, got {other:?}"),
    }
}

#[tokio::test]
async fn exec_runs_safe_batch_args_and_rejects_unquoted_metacharacters() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let script = dir.path().join("echo_args.cmd");
    let marker = dir.path().join("pwned.txt");
    std::fs::write(&script, "@echo off\r\necho FIRST=%1\r\necho ALL=%*\r\n")?;
    let script_str = script.to_string_lossy().into_owned();

    let (host, guest) = duplex(4096);
    tokio::spawn(async move { AgentServer::new(Power).serve(guest).await });
    let client = GuestClient::new(host);

    let safe_req = batch_request(
        &script_str,
        dir.path(),
        &["plain", "--mode=prod", "zz&ver x", ""],
    );
    let stdout = run_batch_stdout(&client, safe_req).await?;
    assert!(stdout.contains("FIRST=plain"), "stdout: {stdout}");
    assert!(stdout.contains("--mode=prod"), "stdout: {stdout}");
    assert!(stdout.contains("\"zz&ver x\""), "stdout: {stdout}");
    assert!(!marker.exists(), "safe batch args created marker file");

    let rel_req = batch_request("./echo_args.cmd", dir.path(), &["rel-ok"]);
    let rel_out = run_batch_stdout(&client, rel_req).await?;
    assert!(rel_out.contains("FIRST=rel-ok"), "stdout: {rel_out}");

    // Whitespace-free script path containing `=` must fail closed and never run `eq.cmd`.
    let decoy = dir.path().join("eq.cmd");
    let decoy_marker = dir.path().join("decoy_ran.txt");
    std::fs::write(
        &decoy,
        format!("@echo off\r\necho decoy>\"{}\"\r\n", decoy_marker.display()),
    )?;
    let eq_dir = dir.path().join("eq=dir");
    std::fs::create_dir_all(&eq_dir)?;
    let eq_script = eq_dir.join("run.cmd");
    std::fs::write(&eq_script, "@echo off\r\necho real\r\n")?;
    let eq_str = eq_script.to_string_lossy().into_owned();
    assert_batch_rejected(
        &client,
        batch_request(&eq_str, dir.path(), &["hi"]),
        "eq=dir script",
    )
    .await?;
    assert!(!decoy_marker.exists(), "eq.cmd decoy script executed");

    for bad_arg in [
        "zz&ver",
        "zz>pwned.txt",
        "zz|hostname",
        "a^b",
        "(x)",
        "%TEMP%",
        "!TEMP!",
        "a\"b",
    ] {
        assert_batch_rejected(
            &client,
            batch_request(&script_str, dir.path(), &[bad_arg]),
            bad_arg,
        )
        .await?;
        assert!(
            !marker.exists(),
            "unsafe batch arg {bad_arg:?} created marker file"
        );
    }
    Ok(())
}
