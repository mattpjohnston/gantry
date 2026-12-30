use std::error::Error;
use std::fs;
use std::path::Path;

use gantry_guest_protocol::{FrameKind, RpcRequest, RpcResponse, read_frame, write_frame};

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

#[tokio::test]
async fn replays_guest_protocol_frame_seed_corpus() -> TestResult {
    let seeds = load_corpus("guest_protocol_frame")?;
    let mut valid_frames = 0_usize;
    let mut invalid_seeds = 0_usize;
    let mut valid_requests = 0_usize;
    let mut valid_responses = 0_usize;

    for (name, data) in &seeds {
        let mut cursor = data.as_slice();
        let mut decoded_any = false;
        for _ in 0..16 {
            let Ok(frame) = read_frame(&mut cursor).await else {
                break;
            };
            decoded_any = true;
            valid_frames += 1;

            let mut encoded = Vec::new();
            write_frame(&mut encoded, &frame).await?;
            let roundtripped = read_frame(&mut encoded.as_slice()).await?;
            assert_eq!(roundtripped, frame, "round-trip mismatch for seed {name}");

            if frame.kind == FrameKind::Control {
                if serde_json::from_slice::<RpcRequest>(&frame.payload).is_ok() {
                    valid_requests += 1;
                }
                if serde_json::from_slice::<RpcResponse>(&frame.payload).is_ok() {
                    valid_responses += 1;
                }
            }
        }
        if !decoded_any {
            invalid_seeds += 1;
        }
        if serde_json::from_slice::<RpcRequest>(data).is_ok() {
            valid_requests += 1;
        }
        if serde_json::from_slice::<RpcResponse>(data).is_ok() {
            valid_responses += 1;
        }
    }

    assert!(valid_frames > 0, "expected valid frame seeds");
    assert!(invalid_seeds > 0, "expected malformed frame seeds");
    assert!(valid_requests > 0, "expected valid RpcRequest seeds");
    assert!(valid_responses > 0, "expected valid RpcResponse seeds");
    Ok(())
}
