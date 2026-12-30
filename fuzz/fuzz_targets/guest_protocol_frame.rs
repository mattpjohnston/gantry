#![no_main]

use std::sync::OnceLock;

use gantry_guest_protocol::{FrameKind, RpcRequest, RpcResponse, read_frame, write_frame};
use libfuzzer_sys::fuzz_target;

static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    RUNTIME
        .get_or_init(|| tokio::runtime::Builder::new_current_thread().build().ok())
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    if let Some(rt) = runtime() {
        rt.block_on(async {
            let mut cursor = data;
            for _ in 0..16 {
                let Ok(frame) = read_frame(&mut cursor).await else {
                    break;
                };
                let mut encoded = Vec::new();
                let write_res = write_frame(&mut encoded, &frame).await;
                assert!(
                    write_res.is_ok(),
                    "valid decoded frame failed to re-encode: {write_res:?}"
                );
                let decoded = read_frame(&mut encoded.as_slice()).await;
                assert!(
                    decoded.is_ok(),
                    "re-encoded frame failed to decode: {decoded:?}"
                );
                if let Ok(roundtripped) = decoded {
                    assert_eq!(roundtripped, frame);
                }
                if frame.kind == FrameKind::Control {
                    let _ = serde_json::from_slice::<RpcRequest>(&frame.payload);
                    let _ = serde_json::from_slice::<RpcResponse>(&frame.payload);
                }
            }
        });
    }

    let _ = serde_json::from_slice::<RpcRequest>(data);
    let _ = serde_json::from_slice::<RpcResponse>(data);
});
