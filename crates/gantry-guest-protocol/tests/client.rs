use gantry_guest_protocol::{
    AgentRequest as Request, AgentResponse as Response, DesktopState, ExecHandle, ExecSession,
    Frame, FrameKind, GuestClient, ProtocolError, RECEIVE_WINDOW, RpcRequest, RpcResponse,
    ScreenshotFormat, SecretEnv, StreamEvent, read_frame, write_frame,
};
use std::{collections::BTreeMap, error::Error, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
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
        code: gantry_guest_protocol::ProtocolErrorCode::Internal,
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
        Err(ProtocolError::Disconnected)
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

#[tokio::test]
async fn full_cancel_queue_fails_pending_call() -> Result {
    let (io, mut peer) = duplex(1);
    let client = GuestClient::new(io);
    // Abandon distinct starts after transmission. One cancel can stall
    // mid-write, 32 can queue, and the next must fail the connection.
    let mut starts = Vec::new();
    for stream_id in 1..=34 {
        tokio::select! {
            _ = client.call(exec_start(), LIMIT) => return Err("start completed without reply".into()),
            call = request(&mut peer) => starts.push((call?.id, stream_id)),
        }
    }
    let server = async {
        assert_eq!(request(&mut peer).await?.body, Request::Ping);
        for (id, stream_id) in starts {
            reply(
                &mut peer,
                id,
                Response::ExecStarted {
                    stream_id,
                    initial_window: 1,
                },
            )
            .await?;
        }
        Ok::<_, Box<dyn Error>>(())
    };
    let (done, result) = timeout(LIMIT, async {
        tokio::join!(server, client.call(Request::Ping, LIMIT))
    })
    .await?;
    done?;
    assert!(matches!(result, Err(ProtocolError::Invalid)));
    Ok(())
}
