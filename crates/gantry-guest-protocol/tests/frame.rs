use gantry_guest_protocol::{
    AgentRequest, ExecSession, Frame, FrameKind, MAX_FRAME_BYTES, ProtocolError, RpcRequest,
    SecretEnv, WindowTracker, read_frame, write_frame,
};
use std::{collections::BTreeMap, error::Error};

type Result = std::result::Result<(), Box<dyn Error>>;

#[tokio::test]
async fn big_endian_wire_layout_and_limits() -> Result {
    let mut frame = Frame::new(FrameKind::CopyData, 0x1234_5678, vec![0, 255]);
    let mut buf = Vec::new();
    write_frame(&mut buf, &frame).await?;
    assert_eq!(buf, b"GNTR\x01\x05\0\0\x12\x34\x56\x78\0\0\0\x02\0\xff");
    assert_eq!(read_frame(&mut buf.as_slice()).await?, frame);
    frame.payload.resize(MAX_FRAME_BYTES, 0);
    buf.clear();
    write_frame(&mut buf, &frame).await?;
    assert_eq!(read_frame(&mut buf.as_slice()).await?, frame);
    frame.payload.push(0);
    assert!(matches!(
        write_frame(&mut Vec::new(), &frame).await,
        Err(ProtocolError::Oversized)
    ));
    Ok(())
}

#[tokio::test]
async fn rejects_bad_headers_before_reading_any_payload() {
    let mut header = *b"GNTR\x01\x01\0\0\0\0\0\0\0\0\0\x01";
    assert!(matches!(
        read_frame(&mut &header[..15]).await,
        Err(ProtocolError::Truncated("header"))
    ));
    assert!(matches!(
        read_frame(&mut header.as_slice()).await,
        Err(ProtocolError::Truncated("payload"))
    ));
    header[12..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        read_frame(&mut header.as_slice()).await,
        Err(ProtocolError::Oversized)
    ));
    header[5] = 99;
    assert!(matches!(
        read_frame(&mut header.as_slice()).await,
        Err(ProtocolError::UnknownKind(99))
    ));
    header[4] = 0;
    assert!(matches!(
        read_frame(&mut header.as_slice()).await,
        Err(ProtocolError::Version(0))
    ));
    header[0] = 0;
    assert!(matches!(
        read_frame(&mut header.as_slice()).await,
        Err(ProtocolError::BadMagic)
    ));
}

#[tokio::test]
async fn credit_waits_and_rejects_underflow_overflow_and_zero() -> Result {
    let window = WindowTracker::new(2);
    assert!(window.try_consume(3).is_err());
    window.try_consume(2)?;
    let wait = window.available();
    tokio::pin!(wait);
    tokio::select! {
        biased;
        _ = &mut wait => return Err("exhausted window was ready".into()),
        () = std::future::ready(()) => window.update(u32::MAX)?,
    }
    assert_eq!(wait.await?, u32::MAX);
    assert!(window.update(1).is_err());
    assert!(window.update(0).is_err());
    assert_eq!(window.available().await?, u32::MAX);
    window.close();
    assert!(matches!(window.update(1), Err(ProtocolError::StreamClosed)));
    assert!(matches!(
        window.try_consume(1),
        Err(ProtocolError::StreamClosed)
    ));
    assert!(matches!(window.update(0), Err(ProtocolError::Credit)));
    Ok(())
}

#[test]
fn secret_values_travel_only_on_the_wire() -> Result {
    let request = RpcRequest {
        id: 9,
        body: AgentRequest::ExecStart {
            argv: vec!["env".into()],
            cwd: None,
            env: BTreeMap::new(),
            secret_env: SecretEnv(BTreeMap::from([("TOKEN".into(), "canary".into())])),
            timeout_ms: 50,
            session: ExecSession::Headless,
            max_output_bytes: 100,
        },
    };
    let frame = Frame::control(&request)?;
    let debug = format!("{request:#?} {frame:?}");
    assert!(debug.contains("TOKEN"));
    assert!(!debug.contains("canary"));
    let body = serde_json::to_value(&request)?;
    assert_eq!(body["body"]["type"], "exec_start");
    assert_eq!(body["body"]["secret_env"]["TOKEN"], "canary");
    assert_eq!(
        serde_json::from_slice::<RpcRequest>(&frame.payload)?,
        request
    );
    assert!(
        serde_json::from_str::<AgentRequest>(
            r#"{"type":"tcp_forward_start","host":"example.org","port":22}"#
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn gui_launch_redacts_secrets_and_omits_them_when_empty() -> Result {
    let request = AgentRequest::GuiLaunch {
        argv: vec!["app".into()],
        cwd: None,
        env: BTreeMap::new(),
        secret_env: SecretEnv(BTreeMap::from([("TOKEN".into(), "canary".into())])),
        wait_ms: 0,
    };
    let debug = format!("{request:?} {request:#?}");
    assert!(debug.contains("TOKEN"));
    assert!(!debug.contains("canary"));
    let mut body = serde_json::to_value(&request)?;
    assert_eq!(body["secret_env"]["TOKEN"], "canary");
    assert_eq!(
        serde_json::from_value::<AgentRequest>(body.clone())?,
        request
    );

    // Without secrets, this is the request that agents built before the field accept.
    let fields = body.as_object_mut().ok_or("not an object")?;
    fields.remove("secret_env");
    let plain = AgentRequest::GuiLaunch {
        argv: vec!["app".into()],
        cwd: None,
        env: BTreeMap::new(),
        secret_env: SecretEnv::default(),
        wait_ms: 0,
    };
    assert_eq!(serde_json::to_value(&plain)?, body);
    assert_eq!(serde_json::from_value::<AgentRequest>(body)?, plain);
    Ok(())
}

#[tokio::test]
async fn v1_rejects_reserved_flags_on_read_and_write() {
    let header = b"GNTR\x01\x01\xab\xcd\0\0\0\0\0\0\0\0";
    assert!(matches!(
        read_frame(&mut header.as_slice()).await,
        Err(ProtocolError::Invalid)
    ));
    let mut frame = Frame::new(FrameKind::Control, 0, vec![]);
    frame.flags = 0xabcd;
    assert!(matches!(
        write_frame(&mut Vec::new(), &frame).await,
        Err(ProtocolError::Invalid)
    ));
}

#[test]
fn tcp_forward_requires_nonzero_port() {
    assert!(
        serde_json::from_str::<AgentRequest>(r#"{"type":"tcp_forward_start","port":0}"#).is_err()
    );
}
