#![cfg(unix)]

use std::{future::poll_fn, task::Poll, time::Duration};

use gantry_guest_protocol::ProtocolError;
use gantry_guest_protocol::transport::{
    AsyncIo, CloudHypervisorVsockTransport, DuplexTransport, GuestTransport, UnixSocketTransport,
    VirtioSerialHostTransport,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::oneshot,
};

async fn accept_vsock(listener: &UnixListener) -> std::io::Result<UnixStream> {
    let (mut stream, _) = listener.accept().await?;
    let mut request = [0; 13];
    stream.read_exact(&mut request).await?;
    assert_eq!(&request, b"CONNECT 9000\n");
    Ok(stream)
}

#[tokio::test]
async fn cloud_hypervisor_retries_guest_reset_and_preserves_bytes_after_handshake()
-> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let socket_path = dir.path().join("vsock.sock");
    let listener = UnixListener::bind(&socket_path)?;
    let server = async {
        drop(accept_vsock(&listener).await?);
        accept_vsock(&listener)
            .await?
            .write_all(b"OK 4294967295\nGNTR")
            .await?;
        Ok::<_, ProtocolError>(())
    };
    let transport = CloudHypervisorVsockTransport {
        socket_path,
        port: 9000,
        timeout: Duration::from_secs(1),
    };
    let (server_result, connection) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(server, transport.connect())
    })
    .await
    .map_err(|_| ProtocolError::Timeout)?;
    server_result?;
    let mut frame_start = [0; 4];
    connection?.read_exact(&mut frame_start).await?;
    assert_eq!(&frame_start, b"GNTR");
    Ok(())
}

#[tokio::test]
async fn cloud_hypervisor_rejects_malformed_or_overlong_replies() -> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let socket_path = dir.path().join("vsock.sock");
    let listener = UnixListener::bind(&socket_path)?;
    let transport = CloudHypervisorVsockTransport {
        socket_path,
        port: 9000,
        timeout: Duration::from_secs(1),
    };
    for reply in [
        b"ERR 9000\n".as_slice(),
        b"OK 4294967296\n",
        b"OK 10000000000\n",
        b"OK +9000\n",
    ] {
        let server = async {
            accept_vsock(&listener).await?.write_all(reply).await?;
            Ok::<_, ProtocolError>(())
        };
        let (server_result, connection) = tokio::join!(server, transport.connect());
        server_result?;
        assert!(matches!(connection, Err(ProtocolError::Handshake)));
    }
    Ok(())
}

#[tokio::test]
async fn cloud_hypervisor_times_out_waiting_for_newline() -> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let socket_path = dir.path().join("vsock.sock");
    let listener = UnixListener::bind(&socket_path)?;
    let (received, keep_open) = oneshot::channel();
    let server = async {
        let mut stream = accept_vsock(&listener).await?;
        stream.write_all(b"OK 9000").await?;
        let _ = keep_open.await;
        Ok::<_, ProtocolError>(())
    };
    let transport = CloudHypervisorVsockTransport {
        socket_path,
        port: 9000,
        timeout: Duration::from_millis(100),
    };
    let (server_result, ()) = tokio::join!(server, async {
        assert!(matches!(
            transport.connect().await,
            Err(ProtocolError::Timeout)
        ));
        let _ = received.send(());
    });
    server_result
}

#[tokio::test]
async fn virtio_serial_retries_and_reconnects() -> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let socket_path = dir.path().join("agent.sock");
    let transport = VirtioSerialHostTransport {
        socket_path: socket_path.clone(),
        timeout: Duration::from_secs(1),
    };
    let mut connect = Box::pin(transport.connect());
    poll_fn(|cx| {
        assert!(connect.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let listener = UnixListener::bind(&socket_path)?;
    let check_data = async |mut connection: Box<dyn AsyncIo>| {
        let (mut peer, _) = listener.accept().await?;
        connection.write_u8(42).await?;
        assert_eq!(peer.read_u8().await?, 42);
        Ok::<_, ProtocolError>(())
    };
    check_data(connect.await?).await?;
    check_data(transport.connect().await?).await?;
    Ok(())
}

// Linux only: macOS refuses the connection when the backlog is full, which looks the same as having
// no listener.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn connect_retries_while_the_listener_backlog_is_full() -> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let socket_path = dir.path().join("agent.sock");
    let socket = tokio::net::UnixSocket::new_stream()?;
    socket.bind(&socket_path)?;
    let listener = socket.listen(1)?;
    let mut waiting = Vec::new();
    let full = loop {
        match UnixStream::connect(&socket_path).await {
            Ok(stream) => waiting.push(stream),
            Err(error) => break error,
        }
    };
    assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);

    let transport = UnixSocketTransport {
        socket_path,
        timeout: Duration::from_secs(1),
    };
    let mut connect = Box::pin(transport.connect());
    poll_fn(|cx| {
        assert!(connect.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    for _ in &waiting {
        listener.accept().await?;
    }
    let mut connection = connect.await?;
    let (mut peer, _) = listener.accept().await?;
    connection.write_u8(42).await?;
    assert_eq!(peer.read_u8().await?, 42);
    Ok(())
}

#[tokio::test]
async fn virtio_serial_times_out_on_missing_socket() -> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let transport = VirtioSerialHostTransport {
        socket_path: dir.path().join("agent.sock"),
        timeout: Duration::from_millis(30),
    };
    assert!(matches!(
        transport.connect().await,
        Err(ProtocolError::Timeout)
    ));
    Ok(())
}

#[tokio::test]
async fn standard_unix_and_duplex_transports_open_streams() -> Result<(), ProtocolError> {
    let dir = tempfile::tempdir()?;
    let socket_path = dir.path().join("bridge.sock");
    let listener = UnixListener::bind(&socket_path)?;
    let unix = UnixSocketTransport {
        socket_path,
        timeout: Duration::from_secs(1),
    };
    let mut stream = unix.connect().await?;
    let (mut peer, _) = listener.accept().await?;
    stream.write_u8(42).await?;
    assert_eq!(peer.read_u8().await?, 42);

    let (duplex, mut peer) = DuplexTransport::pair(16);
    duplex.connect().await?.write_u8(41).await?;
    assert_eq!(peer.read_u8().await?, 41);
    assert!(matches!(
        duplex.connect().await,
        Err(ProtocolError::Disconnected)
    ));
    Ok(())
}
