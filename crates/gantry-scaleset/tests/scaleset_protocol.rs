use std::collections::VecDeque;
use std::error::Error;
use std::sync::{Arc, Mutex};

use gantry_scaleset::{
    CapacityController, GitHubConfigUrl, GitHubScope, RunnerScaleSet, RunnerSetting, ScaleSetAuth,
    ScaleSetClient, ScaleSetLabel,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

type TestResult = Result<(), Box<dyn Error>>;

struct MockResponse {
    status: &'static str,
    body: String,
}

async fn spawn_mock_server<F>(
    build_responses: F,
) -> Result<(Url, Arc<Mutex<Vec<String>>>), Box<dyn Error>>
where
    F: FnOnce(&str) -> Result<Vec<MockResponse>, Box<dyn Error>>,
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_str = format!("http://{addr}");
    let queue = Arc::new(Mutex::new(VecDeque::from(build_responses(&base_str)?)));
    let recorded = Arc::new(Mutex::new(Vec::new()));

    let recorded_clone = Arc::clone(&recorded);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0_u8; 8192];
            let Ok(n) = stream.read(&mut buf).await else {
                break;
            };
            if n == 0 {
                continue;
            }
            if let Ok(mut guard) = recorded_clone.lock() {
                guard.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            let next = queue.lock().ok().and_then(|mut q| q.pop_front());
            let Some(resp) = next else {
                break;
            };
            let wire = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.status,
                resp.body.len(),
                resp.body
            );
            let _ = stream.write_all(wire.as_bytes()).await;
        }
    });

    Ok((Url::parse(&base_str)?, recorded))
}

fn build_roundtrip_fixtures(
    base: &str,
    session_uuid: uuid::Uuid,
) -> Result<Vec<MockResponse>, Box<dyn Error>> {
    let job_body = serde_json::to_string(&vec![serde_json::json!({
        "messageType": "JobAvailable",
        "acquireJobUrl": format!("{base}/acquire"),
        "runnerRequestId": 42,
        "repositoryName": "gantry",
        "ownerName": "mattpjohnston",
        "jobId": "job-1",
        "jobWorkflowRef": "mattpjohnston/gantry/.github/workflows/ci.yml@refs/pull/1/merge",
        "jobDisplayName": "check",
        "workflowRunId": 999,
        "eventName": "pull_request",
        "requestLabels": ["gantry-linux-x64"]
    })])?;

    let message_envelope = serde_json::json!({
        "messageId": 7,
        "body": job_body,
        "statistics": { "totalAvailableJobs": 1, "totalAssignedJobs": 1 }
    })
    .to_string();

    Ok(vec![
        MockResponse {
            status: "201 Created",
            body: r#"{"token":"REG_SECRET_TOKEN"}"#.to_owned(),
        },
        MockResponse {
            status: "200 OK",
            body: serde_json::json!({
                "url": format!("{base}/actions"),
                "token": "ADMIN_JWT_SECRET"
            })
            .to_string(),
        },
        MockResponse {
            status: "200 OK",
            body: r#"{"count":1,"value":[{"id":1,"name":"Default","isDefaultGroup":true,"isHosted":false}]}"#
                .to_owned(),
        },
        MockResponse {
            status: "200 OK",
            body: r#"{"count":0,"value":[]}"#.to_owned(),
        },
        MockResponse {
            status: "200 OK",
            body: r#"{"id":10,"name":"gantry-linux-x64","runnerGroupId":1,"labels":[{"type":"System","name":"gantry-linux-x64"}]}"#
                .to_owned(),
        },
        MockResponse {
            status: "200 OK",
            body: serde_json::json!({
                "sessionId": session_uuid,
                "ownerName": "ws",
                "messageQueueUrl": format!("{base}/queue/messages?sig=TOP_SECRET_SAS"),
                "messageQueueAccessToken": "QUEUE_TOKEN_SECRET"
            })
            .to_string(),
        },
        MockResponse {
            status: "202 Accepted",
            body: String::new(),
        },
        MockResponse {
            status: "200 OK",
            body: message_envelope,
        },
        MockResponse {
            status: "200 OK",
            body: r#"{"count":1,"value":[42]}"#.to_owned(),
        },
        MockResponse {
            status: "200 OK",
            body: r#"{"runner":{"id":77,"name":"gantry-job-42","runnerScaleSetId":10},"encodedJITConfig":"SUPER_SECRET_JIT_CONFIG"}"#.to_owned(),
        },
    ])
}

#[test]
fn parses_repo_org_enterprise_and_ghes_urls() -> TestResult {
    let repo = GitHubConfigUrl::from_repo_slug("mattpjohnston/gantry")?;
    assert_eq!(
        repo.scope(),
        &GitHubScope::Repository {
            owner: "mattpjohnston".to_owned(),
            repo: "gantry".to_owned()
        }
    );
    assert!(repo.is_hosted());
    assert_eq!(
        repo.registration_token_path(),
        "/repos/mattpjohnston/gantry/actions/runners/registration-token"
    );
    assert_eq!(
        repo.api_url("/actions/runner-registration", None)?.as_str(),
        "https://api.github.com/actions/runner-registration"
    );

    let org = GitHubConfigUrl::parse("https://github.com/my-org/")?;
    assert_eq!(
        org.scope(),
        &GitHubScope::Organization {
            org: "my-org".to_owned()
        }
    );

    let ent = GitHubConfigUrl::parse("https://ghes.example.internal/enterprises/acme")?;
    assert!(!ent.is_hosted());
    assert_eq!(
        ent.api_url("/actions/runner-registration", None)?.as_str(),
        "https://ghes.example.internal/api/v3/actions/runner-registration"
    );

    assert!(GitHubConfigUrl::from_repo_slug("bad/slug/extra").is_err());
    assert!(GitHubConfigUrl::parse("ftp://github.com/a/b").is_err());
    Ok(())
}

#[test]
fn capacity_controller_modulates_pause_without_dropping_slots() {
    let cap = CapacityController::new(4);
    assert_eq!(cap.effective_capacity(), 4);
    cap.pause();
    assert_eq!(cap.effective_capacity(), 0);
    cap.set_slots(2);
    assert_eq!(cap.effective_capacity(), 0);
    cap.resume();
    assert_eq!(cap.effective_capacity(), 2);
}

#[tokio::test]
async fn scaleset_client_roundtrip_and_secret_redaction() -> TestResult {
    let session_uuid = uuid::Uuid::new_v4();
    let (base, recorded) =
        spawn_mock_server(|url| build_roundtrip_fixtures(url, session_uuid)).await?;

    let target = GitHubConfigUrl::from_repo_slug("mattpjohnston/gantry")?;
    let client = ScaleSetClient::with_api_base(
        target,
        ScaleSetAuth::PersonalAccessToken("PAT_SECRET_VALUE".to_owned()),
        Some(base),
    )?;
    assert!(!format!("{client:?}").contains("PAT_SECRET_VALUE"));

    let probe = client.probe_connectivity().await?;
    assert_eq!(probe.default_runner_group_id, Some(1));
    assert_eq!(probe.scale_sets, Vec::new());

    let created = client
        .create_scale_set(&RunnerScaleSet {
            id: None,
            name: "gantry-linux-x64".to_owned(),
            runner_group_id: Some(1),
            runner_group_name: None,
            labels: vec![ScaleSetLabel::system("gantry-linux-x64")],
            runner_setting: RunnerSetting {
                disable_update: true,
            },
            statistics: None,
        })
        .await?;
    assert_eq!(created.id, Some(10));

    let session = client.create_session(10, "ws").await?;
    let session_dbg = format!("{session:?}");
    assert!(!session_dbg.contains("QUEUE_TOKEN_SECRET"));
    assert!(!session_dbg.contains("TOP_SECRET_SAS"));

    assert!(client.get_message(&session, None, 0).await?.is_none());

    let msg = client
        .get_message(&session, None, 2)
        .await?
        .ok_or("expected message batch")?;
    assert_eq!(msg.message_id, 7);
    assert_eq!(msg.jobs_available.len(), 1);
    assert_eq!(msg.jobs_available[0].base.runner_request_id, 42);
    assert_eq!(msg.jobs_available[0].base.event_name, "pull_request");
    assert!(
        msg.jobs_available[0]
            .base
            .job_workflow_ref
            .contains("ci.yml")
    );

    assert_eq!(client.acquire_jobs(&session, 10, &[42]).await?, vec![42]);

    let jit = client
        .generate_jit_config(10, "gantry-job-42", "_work")
        .await?;
    assert_eq!(jit.runner.as_ref().map(|r| r.id), Some(77));
    assert!(!format!("{jit:?}").contains("SUPER_SECRET_JIT_CONFIG"));

    let reqs = recorded.lock().map_err(|_| "mutex poisoned")?.clone();
    assert!(
        reqs.iter()
            .any(|r| r.to_ascii_lowercase().contains("x-scalesetmaxcapacity: 0"))
    );
    assert!(
        reqs.iter()
            .any(|r| r.to_ascii_lowercase().contains("x-scalesetmaxcapacity: 2"))
    );
    let acquire_req = reqs
        .iter()
        .find(|r| r.contains("/acquirejobs"))
        .ok_or("missing acquirejobs request")?;
    assert!(acquire_req.contains("Bearer QUEUE_TOKEN_SECRET"));
    assert!(!acquire_req.contains("ADMIN_JWT_SECRET"));
    Ok(())
}
