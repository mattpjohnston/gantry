use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use gantry_daemon::DaemonError;
use gantry_vm::{
    GantryExitCode, TerminateOutcome, read_linux_pid_start_ticks, terminate_verified_pid,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;
use tokio::time::timeout;

use crate::support::{Finished, TestResult, finish, gantry};

const LIMIT: Duration = Duration::from_secs(60);

async fn run(dir: &Path, line: &str) -> TestResult<Finished> {
    finish(gantry(dir).args(line.split_whitespace()), "").await
}

/// Starts `gantry daemon serve` and waits until it listens.
async fn serve(dir: &Path, options: &str) -> TestResult<Child> {
    let mut child = gantry(dir)
        .args(["daemon", "serve"])
        .args(options.split_whitespace())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let mut line = String::new();
    timeout(LIMIT, BufReader::new(stderr).read_line(&mut line)).await??;
    assert!(line.starts_with("gantryd: listening on /"), "{line}");
    Ok(child)
}

async fn end(mut daemon: Child) -> TestResult<ExitStatus> {
    Ok(timeout(LIMIT, daemon.wait()).await??)
}

#[tokio::test]
async fn a_served_daemon_answers_until_it_is_stopped() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let daemon = serve(dir, "--state-dir state --admission direct").await?;

    let ping = "daemon ping --state-dir state";
    let answer: Value = run(dir, &format!("{ping} --json")).await?.exits(0).json()?;
    assert_eq!(answer["schema"], "gantry.daemon/v1");
    assert_eq!(answer["admission"], "fallback-host");
    let answer = run(dir, ping).await?.exits(0).stdout;
    assert!(answer.contains("gantryd") && answer.contains("fallback-host"));
    let swept = run(dir, "daemon reconcile --state-dir state").await?;
    assert!(swept.exits(0).stdout.contains("none"));

    // The state directory belongs to the first daemon.
    let second = run(dir, "daemon serve --state-dir state --socket other/s.sock").await?;
    assert!(second.exits(70).stderr.contains("lock"));
    run(dir, ping).await?.exits(0);

    let stopped = run(dir, "daemon stop --state-dir state").await?.exits(0);
    assert!(stopped.stdout.contains("shutting down"));
    assert_eq!(end(daemon).await?.code(), Some(0));
    assert!(!dir.join("state/gantryd.sock").exists());
    run(dir, ping).await?.exits(70);

    let daemon = serve(dir, "--state-dir state --admission direct").await?;
    let pid = daemon.id().ok_or("gantryd exited")?;
    // `SIGTERM`. If it took a `SIGKILL`, the status below shows that.
    let outcome = terminate_verified_pid(pid, read_linux_pid_start_ticks(pid)).await;
    assert_eq!(outcome, TerminateOutcome::Terminated);
    assert_eq!(end(daemon).await?.code(), Some(0));
    assert!(!dir.join("state/gantryd.sock").exists());
    Ok(())
}

#[tokio::test]
async fn the_admission_mode_follows_flag_then_config_then_cede() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    std::fs::write(dir.join("cede"), "")?;
    run(dir, "init a/b --output gantry.toml").await?.exits(0);
    let config = std::fs::read_to_string(dir.join("gantry.toml"))?;
    assert!(config.contains("admission_mode = \"cede\""), "{config}");
    for (options, admission) in [
        ("--cede-bin ./cede", "cede"),
        ("--cede-bin ./missing", "fallback-host"),
        ("--cede-bin ./missing --config gantry.toml", "cede"),
        (
            "--config gantry.toml --admission fallback-host",
            "fallback-host",
        ),
    ] {
        let daemon = serve(
            dir,
            &format!("--socket run/d.sock --state-dir state {options}"),
        )
        .await?;
        let pong: Value = run(dir, "daemon ping --socket run/d.sock --json")
            .await?
            .exits(0)
            .json()?;
        assert_eq!(pong["admission"], admission, "{options}");
        run(dir, "daemon stop --socket run/d.sock").await?.exits(0);
        assert_eq!(end(daemon).await?.code(), Some(0));
    }

    let broken = "daemon serve --state-dir state --config missing.toml";
    assert!(
        run(dir, broken)
            .await?
            .exits(2)
            .stderr
            .contains("missing.toml")
    );
    Ok(())
}

#[tokio::test]
async fn without_a_daemon_commands_exit_70_and_say_how_to_start_it() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    std::fs::write(dir.join("boot.json"), crate::support::boot().to_string())?;
    let on = "--lease l --owner o --state-dir state";
    for line in [
        "daemon ping --state-dir state".to_owned(),
        "daemon reconcile --state-dir state".to_owned(),
        "daemon stop --state-dir state".to_owned(),
        "create --state-dir state --owner o --os linux --boot-json boot.json".to_owned(),
        format!("inspect {on}"),
        format!("sync in {on} --from . --to /x"),
        format!("exec {on} -- true"),
        format!("destroy {on}"),
    ] {
        let json = line.replacen(" --state-dir", " --json --state-dir", 1);
        let done = run(dir, &json).await?.exits(70);
        let err: DaemonError = done.json()?;
        assert_eq!(err.exit_code, GantryExitCode::InfraFailed);
        for text in ["state/gantryd.sock", "gantry daemon serve"] {
            assert!(err.message.contains(text), "{err}");
            assert!(done.stderr.contains(text), "{done:?}");
        }
        assert_eq!(run(dir, &line).await?.exits(70).stdout, "");
    }
    // Nothing was started.
    assert!(!dir.join("state").exists());

    let mut command = gantry(dir);
    command
        .args(["daemon", "ping"])
        .env("GANTRY_STATE_DIR", "from-env");
    let done = finish(&mut command, "").await?.exits(70);
    assert!(done.stderr.contains("from-env/gantryd.sock"), "{done:?}");
    command.env("GANTRY_SOCKET", "env.sock");
    let done = finish(&mut command, "").await?.exits(70);
    assert!(done.stderr.contains("at env.sock"), "{done:?}");
    Ok(())
}
