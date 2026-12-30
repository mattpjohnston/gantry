use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use gantry_daemon::{
    DaemonConfig, DaemonError, DaemonRequest, DaemonResponse, DaemonServeInputs, PlanKind, RunPlan,
    plan_run, resolve_daemon_plan,
};
use gantry_policy::{AdmissionMode, GantryConfig, TrustTier};
use gantry_vm::{GantryExitCode, LeaseStore};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::timeout;

use crate::support::{TestResult, boot, finish, gantry, sh, spec, stand_in};

const FLAGS: [&str; 2] = ["--print-plan", "--print-configure"];

/// Cargo supplies only this package's binary path. Workspace tests also build gantryd beside it.
fn gantryd(dir: &Path) -> Option<Command> {
    let binary = Path::new(env!("CARGO_BIN_EXE_gantry")).with_file_name("gantryd");
    if !binary.is_file() {
        return None;
    }
    let mut cmd = Command::new(binary);
    cmd.current_dir(dir)
        .env_remove("GANTRY_STATE_DIR")
        .env_remove("GANTRY_SOCKET")
        .kill_on_drop(true);
    Some(cmd)
}

fn serve(dir: &Path) -> Command {
    let mut cmd = gantry(dir);
    cmd.args(["daemon", "serve"]);
    cmd
}

#[tokio::test]
async fn daemon_and_config_plans_agree_across_entry_points() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let cfg = GantryConfig::starter("  worker  ", TrustTier::UnprivilegedPeer, &["a/b".into()])?;
    fs::write(dir.join("gantry.toml"), cfg.to_toml_string()?)?;
    let inputs = DaemonServeInputs {
        state_dir: dir.join("state"),
        socket: None,
        templates_dir: Some(dir.join("images")),
        config: Some(dir.join("gantry.toml")),
        admission: Some(AdmissionMode::FallbackHost),
        cede_bin: dir.join("missing"),
    };
    let (_, _, plan) = resolve_daemon_plan(&inputs)?;
    let expected = format!("{}\n", serde_json::to_string_pretty(&plan)?);
    let policy = plan.policy.ok_or("missing policy")?;
    assert_eq!(policy, cfg.to_plan()?);
    assert_eq!(policy.host.admission_mode, AdmissionMode::Cede);
    assert_eq!(plan.admission, AdmissionMode::FallbackHost);
    for flag in FLAGS {
        let options = [
            flag,
            "--state-dir",
            "state",
            "--config",
            "gantry.toml",
            "--templates-dir",
            "images",
            "--admission",
            "direct",
        ];
        for mut cmd in std::iter::once(serve(dir)).chain(gantryd(dir)) {
            cmd.args(options)
                .arg("--cede-bin")
                .arg(&inputs.cede_bin)
                .env("GANTRY_STATE_DIR", "inherited")
                .env("GANTRY_SOCKET", "other/d.sock");
            let done = finish(&mut cmd, "").await?.exits(0);
            assert_eq!(done.stdout, expected);
        }
        let check = finish(
            gantry(dir).args(["config", "check", "gantry.toml", flag]),
            "",
        )
        .await?
        .exits(0);
        assert_eq!(check.json::<Value>()?, serde_json::to_value(&policy)?);
    }
    assert_eq!(fs::read_dir(dir)?.count(), 1);
    Ok(())
}

#[tokio::test]
async fn run_and_create_print_the_live_daemons_plan_without_booting() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let mut server = gantryd(dir)
        .unwrap_or_else(|| serve(dir))
        .args(["--state-dir", "state", "--admission", "direct"])
        .stderr(Stdio::piped())
        .spawn()?;
    let limit = Duration::from_secs(10);
    let stderr = server.stderr.take().ok_or("missing daemon stderr")?;
    let mut line = String::new();
    timeout(limit, BufReader::new(stderr).read_line(&mut line)).await??;
    assert!(line.starts_with("gantryd: listening on "), "{line}");

    let mut run = spec(json!([sh("true")]));
    run["secret_env"] = json!({"ZETA":"secret-canary-1", "ALPHA":"secret-canary-2"});
    run["workspace_in"] = json!("src");
    run["workspace_out"] = json!("out");
    run["network"] = json!({"mode":"mediated", "vsock_cid":8, "services":[]});
    fs::write(dir.join("spec.json"), run.to_string())?;
    fs::write(dir.join("boot.json"), boot().to_string())?;
    let command = |line: &str| {
        let mut cmd = gantry(dir);
        cmd.env("GANTRY_STATE_DIR", "state")
            .args(line.split_whitespace());
        cmd
    };
    let create = "create --owner run-1 --os linux --boot-json boot.json --network mediated \
                  --vsock-cid 8 --ttl-secs 60 --vcpus 1 --memory-mib 64 --json";
    for flag in FLAGS {
        let printed = finish(command("run --spec spec.json").arg(flag), "")
            .await?
            .exits(0);
        assert!(!printed.stdout.contains("secret-canary"));
        let plan: RunPlan = printed.json()?;
        assert_eq!(plan.kind, PlanKind::Run);
        assert_eq!(plan.backend, "cloud-hypervisor");
        assert_eq!(plan.secret_env_keys, ["ALPHA", "ZETA"]);
        assert_eq!(plan.workspace_in, Some(dir.join("src")));
        assert_eq!(plan.workspace_out, Some(dir.join("out")));
        assert_eq!(plan.guest_workspace, "/workspace");
        let created = finish(command(create).arg(flag), "").await?.exits(0);
        let lease: RunPlan = created.json()?;
        assert_eq!(lease.kind, PlanKind::Lease);
        assert!(lease.steps.is_empty() && lease.secret_env_keys.is_empty());
        assert_eq!(lease.idle_timeout_secs, 60);
        assert_eq!(lease.egress_mode, "mediated");
        assert_eq!(lease.config_fingerprint, plan.config_fingerprint);
        assert_eq!(lease.vmm_launch, plan.vmm_launch);
    }
    run["network"] = json!({
        "mode":"filtered", "tap_device":"tap0", "guest_ip":"10.0.0.2",
        "host_ip":"10.0.0.1", "allow_host_dns":false,
    });
    let mut denied = command("run --spec - --print-plan --json");
    let refused = finish(&mut denied, &run.to_string()).await?.exits(77);
    assert!(!refused.stderr.contains("secret-canary") && !refused.stdout.contains("secret-canary"));
    let error: DaemonError = refused.json()?;
    assert_eq!(error.exit_code, GantryExitCode::PolicyDenied);
    assert!(error.receipt.is_none());
    assert!(
        LeaseStore::open_read_only(dir.join("state"))
            .list(None)?
            .is_empty()
    );
    assert!(!dir.join("out").exists() && !dir.join("state/artifacts").exists());
    finish(&mut command("daemon stop"), "").await?.exits(0);
    assert!(timeout(limit, server.wait()).await??.success());
    Ok(())
}

#[tokio::test]
async fn planning_withholds_secrets_from_the_socket_and_rejects_wrong_answers() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut run = spec(json!([sh("true")]));
    run["secret_env"] = json!({"TOKEN":"secret-canary"});
    fs::write(dir.path().join("spec.json"), run.to_string())?;
    fs::write(dir.path().join("boot.json"), boot().to_string())?;
    let config = DaemonConfig::new(dir.path().join("state"));
    let wrong_kind = plan_run(&config, &serde_json::from_value(run)?)?;
    stand_in(&dir.path().join("d.sock"), move |request| match request {
        DaemonRequest::PlanRun { spec }
            if spec.secret_env.get("TOKEN").is_some_and(String::is_empty) =>
        {
            DaemonResponse::ShuttingDown
        }
        DaemonRequest::PlanLease(_) => DaemonResponse::RunPlanned {
            plan: Box::new(wrong_kind.clone()),
        },
        _ => DaemonResponse::Error(DaemonError::new(
            GantryExitCode::Usage,
            "unexpected request",
        )),
    })?;
    for args in [
        "run --spec spec.json",
        "create --owner o --os linux --boot-json boot.json",
    ] {
        let mut cmd = gantry(dir.path());
        cmd.args(args.split_whitespace())
            .args(["--socket", "d.sock", "--print-plan", "--json"]);
        let done = finish(&mut cmd, "").await?.exits(3);
        assert_eq!(
            done.json::<DaemonError>()?.exit_code,
            GantryExitCode::Undetermined
        );
        assert!(done.stderr.contains("unexpected response"));
    }
    Ok(())
}
