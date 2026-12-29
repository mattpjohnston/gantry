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
