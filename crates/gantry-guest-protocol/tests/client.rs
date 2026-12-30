use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, DesktopState, ExecHandle, ExecSession,
    Frame, FrameKind, GuestClient, ProtocolError, ProtocolErrorCode, RECEIVE_WINDOW, RpcRequest,
    RpcResponse, ScreenshotFormat, SecretEnv, StreamEvent, read_frame, write_frame,
};
use std::{
    collections::BTreeMap,
    error::Error,
    io,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    runtime::Handle,
    sync::oneshot,
    time::timeout,
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const LIMIT: Duration = Duration::from_secs(2);

async fn request(peer: &mut DuplexStream) -> Result<RpcRequest> {
    let frame = read_frame(peer).await?;
    assert_eq!(frame.kind, FrameKind::Control);
    Ok(serde_json::from_slice(&frame.payload)?)
}

async fn reply(peer: &mut DuplexStream, id: u64, body: Response) -> Result {
    write_frame(peer, &Frame::control(&RpcResponse { id, body })?).await?;
    Ok(())
}

async fn open(
    body: Request,
    start: Response,
) -> Result<(GuestClient, DuplexStream, u64, ExecHandle)> {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let server = async {
        let id = request(&mut peer).await?.id;
        reply(&mut peer, id, start).await?;
        Ok::<_, Box<dyn Error>>(id)
    };
    let (id, result) = timeout(LIMIT, async {
        tokio::join!(server, client.call(body, LIMIT))
    })
    .await?;
    Ok((client, peer, id?, result?.stream.ok_or("missing stream")?))
}

#[tokio::test]
async fn reversed_replies_match_their_callers() -> Result {
    let (io, mut peer) = duplex(64);
    let client = GuestClient::new(io);
    let server = async {
        let first = request(&mut peer).await?;
        let second = request(&mut peer).await?;
        assert_ne!(first.id, second.id);
        for call in [second, first] {
            let Request::ShutdownRequest { force } = call.body else {
                return Err("wrong request".into());
            };
            reply(
                &mut peer,
                call.id,
                Response::ShutdownReply { accepted: force },
            )
            .await?;
        }
        Ok::<_, Box<dyn Error>>(())
    };
    let (done, a, b) = timeout(LIMIT, async {
        tokio::join!(
            server,
            client.call(Request::ShutdownRequest { force: false }, LIMIT),
            client.call(Request::ShutdownRequest { force: true }, LIMIT)
        )
    })
    .await?;
    done?;
    assert_eq!(a?.body, Response::ShutdownReply { accepted: false });
    assert_eq!(b?.body, Response::ShutdownReply { accepted: true });
    Ok(())
}

fn exec_start() -> Request {
    Request::ExecStart {
        argv: vec!["cat".into()],
        cwd: None,
        env: BTreeMap::new(),
        secret_env: SecretEnv::default(),
        timeout_ms: 100,
        session: ExecSession::Headless,
        max_output_bytes: 100,
    }
}

#[tokio::test]
async fn exec_immediate_output_cancel_and_terminal_status() -> Result {
    let (io, mut peer) = duplex(4096);
    let client = GuestClient::new(io);
    let exit = Response::ExecExit {
        stream_id: 7,
        code: None,
        signal: Some(15),
        timed_out: false,
        truncated: false,
    };
    let server = async {
        let id = request(&mut peer).await?.id;
        reply(
            &mut peer,
            id,
            Response::ExecStarted {
                stream_id: 7,
                initial_window: 1,
            },
        )
        .await?;
        for kind in [FrameKind::ExecStdout, FrameKind::ExecStderr] {
            write_frame(&mut peer, &Frame::new(kind, 7, vec![42])).await?;
        }
        assert_eq!(
            read_frame(&mut peer).await?,
            Frame::new(FrameKind::ExecStdin, 7, vec![1])
        );
        assert_eq!(read_frame(&mut peer).await?, Frame::window_update(7, 1));
        let cancel = request(&mut peer).await?;
        assert_eq!(cancel.body, Request::ExecCancel { stream_id: 7 });
        reply(&mut peer, cancel.id, exit.clone()).await?;
        reply(&mut peer, id, exit.clone()).await
    };
    let host = async {
        let mut handle = client
            .call(exec_start(), LIMIT)
            .await?
            .stream
            .ok_or("missing exec")?;
        assert_eq!(handle.input.send(&[1, 2]).await?, 1);
        for kind in [FrameKind::ExecStdout, FrameKind::ExecStderr] {
            assert!(
                matches!(handle.output.recv().await?, StreamEvent::Data(f) if f == Frame::new(kind, 7, vec![42]))
            );
        }
        assert_eq!(handle.input.cancel(LIMIT).await?.body, exit);
        assert!(
            matches!(handle.output.recv().await?, StreamEvent::Finished(status) if status == exit)
        );
        Ok::<_, Box<dyn Error>>(())
    };
    timeout(LIMIT, async { tokio::try_join!(host, server) }).await??;
    Ok(())
}

#[tokio::test]
async fn copy_stalls_until_credit_then_sends_and_finishes() -> Result {
    let (_, mut peer, id, mut handle) = open(
        Request::CopyInStart {
            dest_path: "/out".into(),
            max_bytes: 2,
        },
        Response::CopyAccepted {
            stream_id: 5,
            initial_window: 0,
        },
    )
    .await?;
    let send = handle.input.send(b"ab");
    tokio::pin!(send);
    tokio::select! {
        biased;
        _ = &mut send => return Err("sent without credit".into()),
        () = std::future::ready(()) => write_frame(&mut peer, &Frame::window_update(5, 2)).await?,
    }
    assert_eq!(timeout(LIMIT, send).await??, 2);
    assert_eq!(
        timeout(LIMIT, read_frame(&mut peer)).await??,
        Frame::new(FrameKind::CopyData, 5, b"ab".to_vec())
    );
    reply(
        &mut peer,
        id,
        Response::CopyDone {
            stream_id: 5,
            bytes_transferred: 2,
        },
    )
    .await?;
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Finished(Response::CopyDone {
            bytes_transferred: 2,
            ..
        })
    ));
    Ok(())
}

#[tokio::test]
async fn eof_releases_calls_and_both_tcp_halves() -> Result {
    let (client, mut peer, _, mut handle) = open(
        Request::TcpForwardStart {
            port: 22.try_into()?,
        },
        Response::TcpForwardStarted {
            stream_id: 1,
            initial_window: 0,
        },
    )
    .await?;
    let close = async {
        request(&mut peer).await?;
        request(&mut peer).await?;
        drop(peer);
        Ok::<_, Box<dyn Error>>(())
    };
    let (done, a, b, send, recv) = timeout(LIMIT, async {
        tokio::join!(
            close,
            client.call(Request::Ping, LIMIT),
            client.call(Request::DesktopStateQuery, LIMIT),
            handle.input.send(b"x"),
            handle.output.recv()
        )
    })
    .await?;
    done?;
    for result in [a, b] {
        assert!(matches!(result, Err(ProtocolError::Disconnected)));
    }
    assert!(matches!(send, Err(ProtocolError::Disconnected)));
    assert!(matches!(recv, Err(ProtocolError::Disconnected)));
    assert!(matches!(
        client.call(Request::Ping, LIMIT).await,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}

#[tokio::test]
async fn late_reply_after_timeout_does_not_steal_next_call() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    assert!(matches!(
        client.call(Request::Ping, Duration::from_millis(20)).await,
        Err(ProtocolError::Timeout)
    ));
    let server = async {
        let old = request(&mut peer).await?;
        let new = request(&mut peer).await?;
        reply(
            &mut peer,
            old.id,
            Response::ShutdownReply { accepted: false },
        )
        .await?;
        reply(
            &mut peer,
            new.id,
            Response::ShutdownReply { accepted: true },
        )
        .await
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(
            server,
            client.call(Request::ShutdownRequest { force: true }, LIMIT)
        )
    })
    .await?;
    done?;
    assert_eq!(result?.body, Response::ShutdownReply { accepted: true });
    Ok(())
}

#[tokio::test]
async fn screenshot_uses_binary_frames_and_enforces_receive_window() -> Result {
    for size in [8, RECEIVE_WINDOW as usize + 1] {
        let (_, mut peer, _, mut handle) = open(
            Request::ScreenshotRequest {
                format: ScreenshotFormat::Png,
            },
            Response::ScreenshotReply {
                stream_id: 2,
                width: 1,
                height: 2,
                backend: "dxgi".into(),
                desktop_state: DesktopState::DesktopReady,
            },
        )
        .await?;
        let frame = Frame::new(FrameKind::CopyData, 2, vec![255; size]);
        timeout(LIMIT, write_frame(&mut peer, &frame)).await??;
        let event = timeout(LIMIT, handle.output.recv()).await?;
        if size == 8 {
            assert!(matches!(event?, StreamEvent::Data(data) if data == frame));
            write_frame(&mut peer, &Frame::new(FrameKind::StreamClose, 2, vec![])).await?;
            assert!(matches!(
                timeout(LIMIT, handle.output.recv()).await??,
                StreamEvent::Closed
            ));
        } else {
            assert!(matches!(event, Err(ProtocolError::Credit)));
        }
    }
    Ok(())
}

#[tokio::test]
async fn input_only_copy_still_receives_credit() -> Result {
    let (_, mut peer, _, mut handle) = open(
        Request::CopyInStart {
            dest_path: "/x".into(),
            max_bytes: 1,
        },
        Response::CopyAccepted {
            stream_id: 3,
            initial_window: 0,
        },
    )
    .await?;
    drop(handle.output);
    write_frame(&mut peer, &Frame::window_update(3, 1)).await?;
    assert_eq!(timeout(LIMIT, handle.input.send(b"x")).await??, 1);
    handle.input.close().await?;
    assert_eq!(timeout(LIMIT, read_frame(&mut peer)).await??.payload, b"x");
    assert_eq!(
        timeout(LIMIT, read_frame(&mut peer)).await??.kind,
        FrameKind::StreamClose
    );
    Ok(())
}

#[tokio::test]
async fn full_stream_table_refuses_before_transmitting() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let body = Request::TcpForwardStart {
        port: 22.try_into()?,
    };
    let mut handles = Vec::new();
    for stream_id in 1..=16 {
        let server = async {
            let id = request(&mut peer).await?.id;
            reply(
                &mut peer,
                id,
                Response::TcpForwardStarted {
                    stream_id,
                    initial_window: 1,
                },
            )
            .await
        };
        let (done, result) = timeout(LIMIT, async {
            tokio::join!(server, client.call(body.clone(), LIMIT))
        })
        .await?;
        done?;
        handles.push(result?.stream.ok_or("missing stream")?);
    }
    tokio::select! {
        result = client.call(body, LIMIT) => assert!(matches!(result, Err(ProtocolError::Busy))),
        _ = request(&mut peer) => return Err("transmitted a start despite capacity limit".into()),
    }
    Ok(())
}

#[tokio::test]
async fn write_failure_preserves_in_flight_reply() -> Result {
    let (read, mut to_host) = duplex(1024);
    let (write, mut from_host) = duplex(1024);
    let client = GuestClient::new(tokio::io::join(read, write));
    let server = async {
        let id = request(&mut from_host).await?.id;
        drop(from_host);
        // Force a broken pipe on a concurrent RPC before delivering the first reply.
        let other = client.call(Request::Ping, Duration::from_millis(10)).await;
        assert!(matches!(
            other,
            Err(ProtocolError::Timeout | ProtocolError::Io(_))
        ));
        assert!(matches!(
            client.call(Request::Ping, LIMIT).await,
            Err(ProtocolError::Io(_))
        ));
        reply(&mut to_host, id, Response::ShutdownReply { accepted: true }).await
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(
            server,
            client.call(Request::ShutdownRequest { force: false }, LIMIT)
        )
    })
    .await?;
    done?;
    assert_eq!(result?.body, Response::ShutdownReply { accepted: true });
    Ok(())
}

fn copy_out() -> Request {
    Request::CopyOutStart {
        src_path: "/out".into(),
        max_bytes: 2,
    }
}

fn accepted() -> Response {
    Response::CopyAccepted {
        stream_id: 5,
        initial_window: 0,
    }
}

#[tokio::test]
async fn copy_error_after_data_finishes_output_and_wakes_input() -> Result {
    let (_, mut peer, id, mut handle) = open(copy_out(), accepted()).await?;
    let chunk = Frame::new(FrameKind::CopyData, 5, vec![1]);
    write_frame(&mut peer, &chunk).await?;
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Data(data) if data == chunk
    ));
    let error = Response::ErrorReply {
        code: ProtocolErrorCode::Internal,
        message: "read failed".into(),
    };
    let send = handle.input.send(b"x");
    tokio::pin!(send);
    tokio::select! {
        biased;
        _ = &mut send => return Err("sent without credit".into()),
        () = std::future::ready(()) => reply(&mut peer, id, error.clone()).await?,
    }
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Finished(body) if body == error
    ));
    assert!(matches!(
        timeout(LIMIT, send).await?,
        Err(ProtocolError::StreamClosed)
    ));
    Ok(())
}

#[tokio::test]
async fn late_start_cancels_before_and_after_waiter_pruning() -> Result {
    for prune in [false, true] {
        let (io, mut peer) = duplex(1024);
        let client = GuestClient::new(io);
        assert!(matches!(
            client.call(copy_out(), Duration::from_millis(20)).await,
            Err(ProtocolError::Timeout)
        ));
        let old = timeout(LIMIT, request(&mut peer)).await??;
        if prune {
            assert!(matches!(
                client.call(Request::Ping, Duration::from_millis(20)).await,
                Err(ProtocolError::Timeout)
            ));
            assert_eq!(
                timeout(LIMIT, request(&mut peer)).await??.body,
                Request::Ping
            );
        }
        reply(&mut peer, old.id, accepted()).await?;
        let cancel = timeout(LIMIT, request(&mut peer)).await??;
        assert_ne!(cancel.id, old.id);
        assert_eq!(cancel.body, Request::ExecCancel { stream_id: 5 });
    }
    Ok(())
}

#[tokio::test]
async fn last_half_drop_prioritizes_cancel_even_at_capacity() -> Result {
    let (client, mut peer, _, handle) = open(copy_out(), accepted()).await?;
    drop(handle.input);
    assert_eq!(timeout(LIMIT, read_frame(&mut peer)).await??, COPY_CLOSE);
    // Leave 16 calls pending. Drain the first eight, then fill the writer
    // queue without yielding to its task on this single-threaded runtime.
    let mut calls = Vec::new();
    for i in 0..16 {
        let mut ping = Box::pin(client.call(Request::Ping, LIMIT));
        tokio::select! {
            biased;
            _ = &mut ping => return Err("ping completed before reply".into()),
            () = std::future::ready(()) => calls.push(ping),
        }
        if i < 8 {
            assert_eq!(
                timeout(LIMIT, request(&mut peer)).await??.body,
                Request::Ping
            );
        }
    }
    drop(handle.output);
    assert_eq!(
        timeout(LIMIT, request(&mut peer)).await??.body,
        Request::ExecCancel { stream_id: 5 }
    );
    Ok(())
}

#[tokio::test]
async fn spurious_close_preserves_fatal_error_for_pending_and_future_calls() -> Result {
    let (client, mut peer, _, mut handle) = open(copy_out(), accepted()).await?;
    let server = async {
        request(&mut peer).await?;
        write_frame(&mut peer, &Frame::new(FrameKind::StreamClose, 5, vec![])).await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(server, client.call(Request::Ping, LIMIT))
    })
    .await?;
    done?;
    assert!(matches!(result, Err(ProtocolError::Invalid)));
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await?,
        Err(ProtocolError::Invalid)
    ));
    assert!(matches!(
        client.call(Request::Ping, LIMIT).await,
        Err(ProtocolError::Invalid)
    ));
    Ok(())
}

#[tokio::test]
async fn last_handle_flushes_cancel_with_guest_data_in_flight() -> Result {
    let (_, mut peer, _, handle) = open(copy_out(), accepted()).await?;
    write_frame(&mut peer, &Frame::new(FrameKind::CopyData, 5, vec![1])).await?;
    drop(handle);
    assert_eq!(
        timeout(LIMIT, request(&mut peer)).await??.body,
        Request::ExecCancel { stream_id: 5 }
    );
    Ok(())
}

async fn flood_starts(peer: &mut DuplexStream, id: u64) -> Result {
    let frame = Frame::control(&RpcResponse {
        id,
        body: Response::ExecStarted {
            stream_id: 7,
            initial_window: 1,
        },
    })?;
    // Keep the peer's read side idle until the host closes the connection.
    for _ in 0..128 {
        match write_frame(peer, &frame).await {
            Err(ProtocolError::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                return Ok(());
            }
            result => result?,
        }
    }
    Err("host accepted repeated start replies".into())
}

#[tokio::test]
async fn never_issued_start_closes_without_cancel() -> Result {
    let (io, mut peer) = duplex(256);
    let client = GuestClient::new(io);
    timeout(LIMIT, flood_starts(&mut peer, 999_999)).await??;
    assert!(matches!(
        client.call(Request::Ping, LIMIT).await,
        Err(ProtocolError::Invalid)
    ));
    assert!(matches!(
        read_frame(&mut peer).await,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}

#[tokio::test]
async fn repeated_late_start_cancels_once_then_closes() -> Result {
    let (io, mut peer) = duplex(256);
    let client = GuestClient::new(io);
    assert!(matches!(
        client.call(exec_start(), Duration::from_millis(20)).await,
        Err(ProtocolError::Timeout)
    ));
    let id = timeout(LIMIT, request(&mut peer)).await??.id;
    timeout(LIMIT, flood_starts(&mut peer, id)).await??;
    assert!(matches!(
        client.call(Request::Ping, LIMIT).await,
        Err(ProtocolError::Invalid)
    ));
    assert_eq!(
        request(&mut peer).await?.body,
        Request::ExecCancel { stream_id: 7 }
    );
    assert!(matches!(
        read_frame(&mut peer).await,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}

#[tokio::test]
async fn last_client_drop_bounds_blocked_writer_drain() -> Result {
    let (read, _to_host) = duplex(1);
    let (write, mut peer) = duplex(1);
    let client = GuestClient::new(tokio::io::join(read, write));
    // Observe the writer starting a frame, then leave it blocked mid-header.
    tokio::select! {
        result = client.call(Request::Ping, LIMIT) => return Err(format!("unexpected {result:?}").into()),
        byte = peer.read_u8() => assert_eq!(byte?, b'G'),
    }
    // The unused reverse direction stays full until the transport drops.
    peer.write_u8(0).await?;
    drop(client);
    let error = timeout(Duration::from_millis(500), peer.write_u8(0)).await?;
    assert!(matches!(error, Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe));
    Ok(())
}

const COPY_CLOSE: Frame = Frame {
    kind: FrameKind::StreamClose,
    flags: 0,
    stream_id: 5,
    payload: Vec::new(),
};

/// The start request and reply of every stream type that takes host input.
fn starts() -> Result<[(Request, Response); 4]> {
    let copy_in = Request::CopyInStart {
        dest_path: "/in".into(),
        max_bytes: 2,
    };
    let forward = Request::TcpForwardStart {
        port: 22.try_into()?,
    };
    let exec_started = Response::ExecStarted {
        stream_id: 5,
        initial_window: 64,
    };
    let copy_accepted = Response::CopyAccepted {
        stream_id: 5,
        initial_window: 64,
    };
    let forward_started = Response::TcpForwardStarted {
        stream_id: 5,
        initial_window: 64,
    };
    Ok([
        (exec_start(), exec_started),
        (copy_in, copy_accepted.clone()),
        (copy_out(), copy_accepted),
        (forward, forward_started),
    ])
}

/// Checks that the host sent nothing before this Ping, and still answers.
async fn assert_only_ping_follows(client: &GuestClient, peer: &mut DuplexStream) -> Result {
    let ready = Response::ShutdownReply { accepted: true };
    let server = async {
        let ping = request(peer).await?;
        assert_eq!(ping.body, Request::Ping);
        reply(peer, ping.id, ready.clone()).await
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(server, client.call(Request::Ping, LIMIT))
    })
    .await?;
    done?;
    assert_eq!(result?.body, ready);
    Ok(())
}

/// Checks that writes fail, including an empty one that needs no credit.
async fn assert_input_closed(handle: &mut ExecHandle) {
    for bytes in [&b"x"[..], b""] {
        let result = handle.input.send(bytes).await;
        assert!(
            matches!(result, Err(ProtocolError::StreamClosed)),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn error_reply_ends_every_stream_type_without_a_cancel() -> Result {
    let error = Response::ErrorReply {
        code: ProtocolErrorCode::Internal,
        message: "failed".into(),
    };
    for (start, started) in starts()? {
        // The guest refuses to start.
        let (io, mut peer) = duplex(1024);
        let client = GuestClient::new(io);
        let server = async {
            let id = request(&mut peer).await?.id;
            reply(&mut peer, id, error.clone()).await
        };
        let (done, refused) = timeout(LIMIT, async {
            tokio::join!(server, client.call(start.clone(), LIMIT))
        })
        .await?;
        done?;
        let refused = refused?;
        assert_eq!(refused.body, error);
        assert!(refused.stream.is_none());
        assert_only_ping_follows(&client, &mut peer).await?;

        // The guest fails after starting.
        let (client, mut peer, id, mut handle) = open(start, started).await?;
        reply(&mut peer, id, error.clone()).await?;
        assert!(matches!(
            timeout(LIMIT, handle.output.recv()).await??,
            StreamEvent::Finished(body) if body == error
        ));
        assert_input_closed(&mut handle).await;
        drop(handle);
        assert_only_ping_follows(&client, &mut peer).await?;
    }
    Ok(())
}

#[tokio::test]
async fn dropping_a_handle_cancels_every_stream_type_without_eof() -> Result {
    for (start, started) in starts()? {
        let (client, mut peer, _, handle) = open(start, started).await?;
        drop(handle);
        assert_eq!(
            timeout(LIMIT, request(&mut peer)).await??.body,
            Request::ExecCancel { stream_id: 5 }
        );
        assert_only_ping_follows(&client, &mut peer).await?;
    }
    Ok(())
}

#[tokio::test]
async fn dropping_only_the_input_sends_eof_and_keeps_the_output() -> Result {
    for (start, started) in starts()? {
        let (client, mut peer, id, mut handle) = open(start, started).await?;
        drop(handle.input);
        assert_eq!(timeout(LIMIT, read_frame(&mut peer)).await??, COPY_CLOSE);
        let done = Response::CopyDone {
            stream_id: 5,
            bytes_transferred: 0,
        };
        reply(&mut peer, id, done.clone()).await?;
        assert!(matches!(
            timeout(LIMIT, handle.output.recv()).await??,
            StreamEvent::Finished(body) if body == done
        ));
        drop(handle.output);
        assert_only_ping_follows(&client, &mut peer).await?;
    }

    // An explicit close is not repeated. Dropping the output still cancels.
    let (_, mut peer, _, mut handle) = open(copy_out(), accepted()).await?;
    handle.input.close().await?;
    handle.input.close().await?;
    drop(handle.input);
    assert_eq!(timeout(LIMIT, read_frame(&mut peer)).await??, COPY_CLOSE);
    drop(handle.output);
    assert_eq!(
        timeout(LIMIT, request(&mut peer)).await??.body,
        Request::ExecCancel { stream_id: 5 }
    );
    Ok(())
}

#[tokio::test]
async fn eof_from_a_dropped_input_follows_the_data_in_a_full_queue() -> Result {
    let [exec, ..] = starts()?;
    let (_client, mut peer, _, handle) = open(exec.0, exec.1).await?;
    let ExecHandle { mut input, output } = handle;
    // The writer cannot run until this test waits, so the ninth send finds the queue full.
    let mut sent = 0;
    loop {
        tokio::select! {
            biased;
            result = input.send(b"x") => sent += result?,
            () = std::future::ready(()) => break,
        }
    }
    assert_eq!(sent, 8);
    // The input can go away on a thread that has no runtime.
    assert!(std::thread::spawn(move || drop(input)).join().is_ok());
    for _ in 0..sent {
        let frame = timeout(LIMIT, read_frame(&mut peer)).await??;
        assert_eq!(frame, Frame::new(FrameKind::ExecStdin, 5, b"x".to_vec()));
    }
    assert_eq!(timeout(LIMIT, read_frame(&mut peer)).await??, COPY_CLOSE);
    drop(output);
    Ok(())
}

#[tokio::test]
async fn writing_after_a_normal_close_reports_stream_closed() -> Result {
    let [(exec, exec_started), _, _, (forward, forward_started)] = starts()?;
    let (client, mut peer, _, mut handle) = open(exec.clone(), exec_started.clone()).await?;
    handle.input.close().await?;
    assert_input_closed(&mut handle).await;
    assert_eq!(timeout(LIMIT, read_frame(&mut peer)).await??, COPY_CLOSE);
    assert_only_ping_follows(&client, &mut peer).await?;

    // The guest can end the stream first: a program exits, or a service closes.
    let (client, mut peer, id, mut handle) = open(exec, exec_started).await?;
    let exit = Response::ExecExit {
        stream_id: 5,
        code: Some(0),
        signal: None,
        timed_out: false,
        truncated: false,
    };
    reply(&mut peer, id, exit).await?;
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Finished(_)
    ));
    assert_input_closed(&mut handle).await;
    assert!(matches!(
        handle.input.close().await,
        Err(ProtocolError::StreamClosed)
    ));
    assert_only_ping_follows(&client, &mut peer).await?;

    let (client, mut peer, _, mut handle) = open(forward, forward_started).await?;
    write_frame(&mut peer, &COPY_CLOSE).await?;
    assert!(matches!(
        timeout(LIMIT, handle.output.recv()).await??,
        StreamEvent::Closed
    ));
    assert_input_closed(&mut handle).await;
    assert_only_ping_follows(&client, &mut peer).await?;

    // A lost connection is still reported as one.
    let (_client, peer, _, mut handle) = open(copy_out(), accepted()).await?;
    drop(peer);
    for bytes in [&b"x"[..], b""] {
        assert!(matches!(
            timeout(LIMIT, handle.input.send(bytes)).await?,
            Err(ProtocolError::Disconnected)
        ));
    }
    Ok(())
}

/// Holds up the host's reader at the moment it publishes an event, until `written` signals.
struct HoldReader {
    published: mpsc::Sender<()>,
    written: Mutex<mpsc::Receiver<()>>,
    woken: AtomicBool,
    completed: Arc<AtomicBool>,
}

impl Wake for HoldReader {
    fn wake(self: Arc<Self>) {
        if !self.woken.swap(true, Ordering::AcqRel) {
            let _ = self.published.send(());
            if let Ok(written) = self.written.lock()
                && written.recv_timeout(LIMIT).is_ok()
            {
                self.completed.store(true, Ordering::Release);
            }
        }
    }
}

#[tokio::test]
async fn send_window_closes_before_the_terminal_event_is_visible() -> Result {
    let [(exec, exec_started), _, _, (forward, forward_started)] = starts()?;
    for (start, started) in [(exec, exec_started), (forward, forward_started)] {
        let is_exec = matches!(start, Request::ExecStart { .. });
        // The guest grants 64 bytes of credit, and none of it is used.
        let (_client, mut peer, id, handle) = open(start, started).await?;
        let ExecHandle {
            mut input,
            mut output,
        } = handle;
        let (published, seen) = mpsc::channel();
        let (wrote, written) = mpsc::channel();
        let completed = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(HoldReader {
            published,
            written: Mutex::new(written),
            woken: AtomicBool::new(false),
            completed: Arc::clone(&completed),
        }));
        let runtime = Handle::current();
        let writer = tokio::task::spawn_blocking(move || {
            seen.recv_timeout(LIMIT).ok()?;
            let result = runtime.block_on(input.send(b"x"));
            let _ = wrote.send(());
            Some(result)
        });

        let mut event = pin!(output.recv());
        let first = event.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(first.is_pending());
        if is_exec {
            let error = Response::ErrorReply {
                code: ProtocolErrorCode::Internal,
                message: "failed".into(),
            };
            reply(&mut peer, id, error).await?;
        } else {
            write_frame(&mut peer, &COPY_CLOSE).await?;
        }
        // Waiting for the writer runs the reader, which wakes `event` through `HoldReader`.
        let result = writer.await?.ok_or("no event was published")?;
        assert!(
            matches!(result, Err(ProtocolError::StreamClosed)),
            "{result:?}"
        );
        assert!(matches!(
            timeout(LIMIT, event).await??,
            StreamEvent::Finished(Response::ErrorReply { .. }) | StreamEvent::Closed
        ));
        assert!(
            completed.load(Ordering::Acquire),
            "reader resumed before writer completed"
        );
    }
    Ok(())
}

const OPEN: u32 = 12;
const ABANDONED: u32 = 64;

async fn late_start(peer: &mut DuplexStream, id: u64) -> Result {
    let started = Response::ExecStarted {
        stream_id: u32::try_from(id)?,
        initial_window: 1,
    };
    reply(peer, id, started).await
}

/// Queues 76 cancels while the peer reads nothing: 12 for dropped streams and 64 for abandoned
/// starts that were answered late. Every start has its RPC ID as its stream ID.
async fn burst_of_cancels() -> Result<(GuestClient, DuplexStream)> {
    let (io, mut peer) = duplex(1);
    let client = GuestClient::new(io);
    let mut handles = Vec::new();
    for _ in 0..OPEN {
        let server = async {
            let id = request(&mut peer).await?.id;
            late_start(&mut peer, id).await
        };
        let (done, result) = timeout(LIMIT, async {
            tokio::join!(server, client.call(exec_start(), LIMIT))
        })
        .await?;
        done?;
        handles.push(result?.stream.ok_or("missing stream")?);
    }
    let mut abandoned = Vec::new();
    for _ in 0..ABANDONED {
        tokio::select! {
            _ = client.call(exec_start(), LIMIT) => return Err("start completed without reply".into()),
            call = request(&mut peer) => abandoned.push(call?.id),
        }
    }
    drop(handles);
    for id in abandoned {
        timeout(LIMIT, late_start(&mut peer, id)).await??;
    }
    settle(&mut peer).await?;
    Ok((client, peer))
}

/// Returns once the host has handled every earlier frame. The one-byte pipe takes the end of this
/// one, for a stream that does not exist, only after the host has started reading it.
async fn settle(peer: &mut DuplexStream) -> Result {
    timeout(LIMIT, write_frame(peer, &Frame::window_update(9_999, 1))).await??;
    Ok(())
}

#[tokio::test]
async fn burst_of_late_replies_is_cancelled_without_failing_the_connection() -> Result {
    let (client, mut peer) = burst_of_cancels().await?;
    let mut cancelled = Vec::new();
    for _ in 0..OPEN + ABANDONED {
        let Request::ExecCancel { stream_id } = timeout(LIMIT, request(&mut peer)).await??.body
        else {
            return Err("expected a cancel".into());
        };
        cancelled.push(stream_id);
    }
    assert!(cancelled.into_iter().eq(1..=OPEN + ABANDONED));
    assert_only_ping_follows(&client, &mut peer).await
}

#[tokio::test]
async fn full_cancel_queue_fails_pending_call() -> Result {
    let (client, mut peer) = burst_of_cancels().await?;
    // Only a guest that answers starts it has not received can go past the queue's 80 slots and
    // the cancel being written. Each request and each of the 76 cancels so far took one RPC ID.
    let first = u64::from(2 * (OPEN + ABANDONED) + 1);
    for _ in 0..6 {
        tokio::select! {
            biased;
            _ = client.call(exec_start(), LIMIT) => return Err("start completed without reply".into()),
            () = std::future::ready(()) => {}
        }
    }
    let ping = client.call(Request::Ping, LIMIT);
    tokio::pin!(ping);
    let fill = async {
        for id in first..first + 5 {
            late_start(&mut peer, id).await?;
        }
        settle(&mut peer).await
    };
    tokio::select! {
        biased;
        result = &mut ping => return Err(format!("failed below capacity: {result:?}").into()),
        done = fill => done?,
    }
    // The host stops reading when the queue overflows, so this write need not finish.
    let (_, result) = timeout(LIMIT, async {
        tokio::join!(late_start(&mut peer, first + 5), ping)
    })
    .await?;
    assert!(matches!(result, Err(ProtocolError::Invalid)));
    Ok(())
}

struct ReentryProbe {
    completed: Arc<AtomicBool>,
    done: oneshot::Receiver<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ReentryProbe {
    async fn finish(mut self) -> Result {
        // Leave headroom over the probe's own synchronous `LIMIT` so a lock-held regression
        // surfaces the assertion below instead of a generic timeout error.
        timeout(LIMIT + Duration::from_secs(1), &mut self.done).await??;
        assert!(
            self.completed.load(Ordering::Acquire),
            "reentrant probe timed out waiting for pending lock"
        );
        if let Some(thread) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || thread.join()).await;
        }
        Ok(())
    }
}

struct ReentrantWaker {
    start: Mutex<Option<mpsc::Sender<()>>>,
    finished: Mutex<mpsc::Receiver<()>>,
    completed: Arc<AtomicBool>,
    done: Mutex<Option<oneshot::Sender<()>>>,
}

impl Wake for ReentrantWaker {
    fn wake(self: Arc<Self>) {
        // Run the reentrant call on a helper thread with a synchronous deadline so a lock-held
        // wake regression fails loudly instead of deadlocking the Tokio test thread forever.
        let start = self.start.lock().ok().and_then(|mut slot| slot.take());
        if let Some(start) = start {
            let _ = start.send(());
            if let Ok(finished) = self.finished.lock()
                && finished.recv_timeout(LIMIT).is_ok()
            {
                self.completed.store(true, Ordering::Release);
            }
            if let Ok(mut done) = self.done.lock()
                && let Some(tx) = done.take()
            {
                let _ = tx.send(());
            }
        }
    }
}

fn reentrant_waker(action: impl FnOnce() + Send + 'static) -> (Waker, ReentryProbe) {
    let (start_tx, start_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();
    let (done_tx, done_rx) = oneshot::channel();
    let completed = Arc::new(AtomicBool::new(false));
    let thread = std::thread::spawn(move || {
        if start_rx.recv_timeout(LIMIT).is_ok() {
            action();
            let _ = finished_tx.send(());
        }
    });
    let waker = Waker::from(Arc::new(ReentrantWaker {
        start: Mutex::new(Some(start_tx)),
        finished: Mutex::new(finished_rx),
        completed: Arc::clone(&completed),
        done: Mutex::new(Some(done_tx)),
    }));
    (
        waker,
        ReentryProbe {
            completed,
            done: done_rx,
            thread: Some(thread),
        },
    )
}

async fn open_on(
    client: &GuestClient,
    peer: &mut DuplexStream,
    stream_id: u32,
    initial_window: u32,
) -> Result<ExecHandle> {
    let start = Response::ExecStarted {
        stream_id,
        initial_window,
    };
    let server = async {
        let id = request(peer).await?.id;
        reply(peer, id, start).await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(server, client.call(exec_start(), LIMIT))
    })
    .await?;
    done?;
    Ok(result?.stream.ok_or("missing stream")?)
}

struct FailWriteIo {
    failed: Arc<AtomicBool>,
    read_waker: Arc<Mutex<Option<Waker>>>,
}

impl AsyncRead for FailWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        if let Ok(mut slot) = self.read_waker.lock() {
            *slot = Some(cx.waker().clone());
        }
        if self.failed.load(Ordering::Acquire) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for FailWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.failed.store(true, Ordering::Release);
        if let Ok(mut slot) = self.read_waker.lock()
            && let Some(waker) = slot.take()
        {
            waker.wake();
        }
        Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn close_wakes_call_recv_and_send_without_holding_pending_lock() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let ExecHandle {
        mut input,
        mut output,
    } = open_on(&client, &mut peer, 5, 0).await?;

    let mut ping = pin!(client.call(Request::Ping, LIMIT));
    let mut recv = pin!(output.recv());
    let mut send = pin!(input.send(b"x"));

    let (call_waker, call_done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });
    let (recv_waker, recv_done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });
    let (send_waker, send_done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });

    assert!(
        ping.as_mut()
            .poll(&mut Context::from_waker(&call_waker))
            .is_pending()
    );
    assert!(
        recv.as_mut()
            .poll(&mut Context::from_waker(&recv_waker))
            .is_pending()
    );
    assert!(
        send.as_mut()
            .poll(&mut Context::from_waker(&send_waker))
            .is_pending()
    );

    client.close();

    call_done.finish().await?;
    recv_done.finish().await?;
    send_done.finish().await?;
    assert!(matches!(
        timeout(LIMIT, ping).await?,
        Err(ProtocolError::Disconnected)
    ));
    assert!(matches!(
        timeout(LIMIT, recv).await?,
        Err(ProtocolError::Disconnected)
    ));
    assert!(matches!(
        timeout(LIMIT, send).await?,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}

#[tokio::test]
async fn send_after_nested_close_returns_disconnected() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let ExecHandle { mut input, .. } = open_on(&client, &mut peer, 5, 1).await?;
    let mut ping = pin!(client.call(Request::Ping, LIMIT));
    let (send_result_tx, send_result_rx) = oneshot::channel();
    let runtime = Handle::current();
    let (waker, done) = reentrant_waker({
        let c = client.clone();
        move || {
            c.close();
            let result = runtime.block_on(input.send(b"x"));
            let _ = send_result_tx.send(result);
        }
    });
    assert!(
        ping.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    client.close();

    done.finish().await?;
    let nested_send = timeout(LIMIT, send_result_rx).await??;
    assert!(
        matches!(nested_send, Err(ProtocolError::Disconnected)),
        "expected Disconnected after nested close, got {nested_send:?}"
    );
    assert!(matches!(
        timeout(LIMIT, ping).await?,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}

#[tokio::test]
async fn reader_eof_wakes_recv_and_send_without_holding_pending_lock() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let ExecHandle {
        mut input,
        mut output,
    } = open_on(&client, &mut peer, 5, 0).await?;

    let mut recv = pin!(output.recv());
    let mut send = pin!(input.send(b"x"));

    let (recv_waker, recv_done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });
    let (send_waker, send_done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });

    assert!(
        recv.as_mut()
            .poll(&mut Context::from_waker(&recv_waker))
            .is_pending()
    );
    assert!(
        send.as_mut()
            .poll(&mut Context::from_waker(&send_waker))
            .is_pending()
    );

    drop(peer);

    recv_done.finish().await?;
    send_done.finish().await?;
    assert!(matches!(
        timeout(LIMIT, recv).await?,
        Err(ProtocolError::Disconnected)
    ));
    assert!(matches!(
        timeout(LIMIT, send).await?,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}

#[tokio::test]
async fn writer_error_wakes_call_without_holding_pending_lock() -> Result {
    let io = FailWriteIo {
        failed: Arc::new(AtomicBool::new(false)),
        read_waker: Arc::new(Mutex::new(None)),
    };
    let client = GuestClient::new(io);
    let mut ping = pin!(client.call(Request::Ping, LIMIT));
    let (waker, done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });
    assert!(
        ping.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    done.finish().await?;
    assert!(matches!(
        timeout(LIMIT, ping).await?,
        Err(ProtocolError::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe
    ));
    Ok(())
}

#[tokio::test]
async fn window_update_wakes_send_without_holding_pending_lock() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let ExecHandle { mut input, .. } = open_on(&client, &mut peer, 5, 0).await?;
    let sibling = open_on(&client, &mut peer, 6, 1).await?;

    let mut send = pin!(input.send(b"hi"));
    let (waker, done) = reentrant_waker(move || drop(sibling));
    assert!(
        send.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    write_frame(&mut peer, &Frame::window_update(5, 2)).await?;
    done.finish().await?;
    assert_eq!(timeout(LIMIT, send).await??, 2);

    let mut saw_data = false;
    let mut saw_cancel = false;
    for _ in 0..2 {
        let frame = timeout(LIMIT, read_frame(&mut peer)).await??;
        match frame.kind {
            FrameKind::ExecStdin => {
                assert_eq!(frame.stream_id, 5);
                assert_eq!(frame.payload, b"hi");
                saw_data = true;
            }
            FrameKind::Control => {
                let rpc: RpcRequest = serde_json::from_slice(&frame.payload)?;
                assert_eq!(rpc.body, Request::ExecCancel { stream_id: 6 });
                saw_cancel = true;
            }
            other => return Err(format!("unexpected frame kind: {other:?}").into()),
        }
    }
    assert!(saw_data && saw_cancel);
    Ok(())
}

#[tokio::test]
async fn data_delivery_wakes_recv_without_holding_pending_lock() -> Result {
    let (io, mut peer) = duplex(1024);
    let client = GuestClient::new(io);
    let ExecHandle {
        input: _input,
        mut output,
    } = open_on(&client, &mut peer, 5, 1).await?;
    let sibling = open_on(&client, &mut peer, 6, 1).await?;

    let mut recv = pin!(output.recv());
    let (waker, done) = reentrant_waker(move || drop(sibling));
    assert!(
        recv.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    let data = Frame::new(FrameKind::ExecStdout, 5, b"hello".to_vec());
    write_frame(&mut peer, &data).await?;
    done.finish().await?;
    match timeout(LIMIT, recv).await?? {
        StreamEvent::Data(frame) => {
            assert_eq!(frame.stream_id, 5);
            assert_eq!(frame.payload, b"hello");
        }
        other => return Err(format!("unexpected event: {other:?}").into()),
    }
    let cancel = timeout(LIMIT, request(&mut peer)).await??;
    assert_eq!(cancel.body, Request::ExecCancel { stream_id: 6 });
    Ok(())
}

#[tokio::test]
async fn stream_drop_cancel_overflow_wakes_call_without_holding_pending_lock() -> Result {
    let (client, mut peer) = burst_of_cancels().await?;
    // Each request and each of the 76 cancels so far took one RPC ID.
    let first = u64::from(2 * (OPEN + ABANDONED) + 1);
    let mut open_call = pin!(client.call(exec_start(), LIMIT));
    let noop = Waker::noop();
    assert!(
        open_call
            .as_mut()
            .poll(&mut Context::from_waker(noop))
            .is_pending()
    );
    timeout(LIMIT, late_start(&mut peer, first)).await??;
    let extra = timeout(LIMIT, open_call)
        .await??
        .stream
        .ok_or("missing stream")?;

    for _ in 0..5 {
        tokio::select! {
            biased;
            _ = client.call(exec_start(), LIMIT) => return Err("start completed without reply".into()),
            () = std::future::ready(()) => {}
        }
    }
    for id in first + 1..first + 6 {
        timeout(LIMIT, late_start(&mut peer, id)).await??;
    }
    settle(&mut peer).await?;

    let mut ping = pin!(client.call(Request::Ping, LIMIT));
    let (waker, done) = reentrant_waker({
        let c = client.clone();
        move || c.close()
    });
    assert!(
        ping.as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    drop(extra);
    done.finish().await?;
    assert!(matches!(
        timeout(LIMIT, ping).await?,
        Err(ProtocolError::Invalid)
    ));
    Ok(())
}

#[tokio::test]
async fn writer_error_rejects_stream_send_during_read_drain() -> Result {
    let (read, mut to_host) = duplex(1024);
    let (write, mut from_host) = duplex(1024);
    let client = GuestClient::new(tokio::io::join(read, write));
    let open_server = async {
        let id = request(&mut from_host).await?.id;
        reply(
            &mut to_host,
            id,
            Response::ExecStarted {
                stream_id: 5,
                initial_window: 0,
            },
        )
        .await
    };
    let (opened, call_res) = timeout(LIMIT, async {
        tokio::join!(open_server, client.call(exec_start(), LIMIT))
    })
    .await?;
    opened?;
    let ExecHandle {
        mut input,
        output: _output,
    } = call_res?.stream.ok_or("missing stream")?;

    let server = async {
        let id = request(&mut from_host).await?.id;
        drop(from_host);
        // Force a broken pipe on a concurrent RPC before delivering the first reply.
        let other = client.call(Request::Ping, Duration::from_millis(10)).await;
        assert!(matches!(
            other,
            Err(ProtocolError::Timeout | ProtocolError::Io(_))
        ));
        assert!(matches!(
            client.call(Request::Ping, LIMIT).await,
            Err(ProtocolError::Io(_))
        ));
        let noop = Waker::noop();
        let mut cx = Context::from_waker(noop);
        assert!(matches!(
            pin!(input.send(b"")).poll(&mut cx),
            Poll::Ready(Err(ProtocolError::Io(_)))
        ));
        assert!(matches!(
            pin!(input.send(b"x")).poll(&mut cx),
            Poll::Ready(Err(ProtocolError::Io(_)))
        ));
        reply(&mut to_host, id, Response::ShutdownReply { accepted: true }).await
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(
            server,
            client.call(Request::ShutdownRequest { force: false }, LIMIT)
        )
    })
    .await?;
    done?;
    assert_eq!(result?.body, Response::ShutdownReply { accepted: true });
    Ok(())
}
