use std::fs;
use std::process::Stdio;

use gantry_daemon::{DaemonError, ExecResult};
use gantry_vm::GantryExitCode;
use serde_json::{Value, json};

use crate::support::{Host, OWNER, TestResult, boot, eventually, finish};

#[tokio::test]
async fn an_agent_works_in_a_lease_step_by_step() -> TestResult {
    let host = Host::start().await?;
    let id = host.create("--key job").await?;
    let on = format!("--lease {id} --owner {OWNER}");
    let guest = host.path("guest/project");
    let guest = guest.display();
    host.write("in/a.txt", "before\n")?;

    let shown: Value = host
        .run(&format!("inspect --lease {id} --json"))
        .await?
        .exits(0)
        .json()?;
    assert_eq!(shown["lease"]["lease_id"], json!(id));
    assert_eq!(shown["vm_state"], "running");
    assert_eq!(shown["cede_pause"]["paused"], false);
    let shown = host.run(&format!("inspect {on}")).await?.exits(0).stdout;
    for text in [id.as_str(), "running", "not paused", "ready"] {
        assert!(shown.contains(text), "no {text} in {shown}");
    }

    let synced: Value = host
        .run(&format!("sync in {on} --from in --to {guest} --json"))
        .await?
        .exits(0)
        .json()?;
    assert!(synced["archive_bytes"].as_u64() > Some(0), "{synced}");
    let options = format!("--cwd {guest} --env WORD=after");
    host.exec(&id, &options, "echo $WORD > a.txt")
        .await?
        .exits(0);
    host.run(&format!("sync out {on} --from {guest} --to out"))
        .await?
        .exits(0);
    assert_eq!(fs::read_to_string(host.path("out/a.txt"))?, "after\n");

    let diff = format!("diff {on} --baseline in --guest-dir {guest}");
    let made: Value = host
        .run(&format!("{diff} --output changes.diff --json"))
        .await?
        .exits(0)
        .json()?;
    assert_eq!(made["diff_path"], json!(host.path("changes.diff")));
    let changes = fs::read_to_string(host.path("changes.diff"))?;
    assert!(changes.contains("-before\n+after\n"), "{changes}");
    let made = host.run(&diff).await?.exits(0).stdout;
    assert!(made.contains("workspace.diff"), "{made}");

    let shot = format!("screenshot {on} --name desk");
    let saved: Value = host
        .run(&format!("{shot} --output desk.png --json"))
        .await?
        .exits(0)
        .json()?;
    assert_eq!(saved["screenshot"]["source"], "guest_dxgi");
    assert!(fs::read(host.path("desk.png"))?.ends_with(b"guest frame"));
    let saved = host.run(&format!("{shot} --source host")).await?.exits(0);
    assert!(saved.stdout.contains("desk.png (host_qmp)"), "{saved:?}");

    let destroyed: Value = host
        .run(&format!("destroy {on} --json"))
        .await?
        .exits(0)
        .json()?;
    assert_eq!(destroyed["lease"]["state"], "released");
    let shown = host.run(&format!("inspect {on}")).await?.exits(0).stdout;
    assert!(shown.contains("released"), "{shown}");
    let listed: Value = host
        .run("lease --state-dir state list --json")
        .await?
        .exits(0)
        .json()?;
    assert_eq!(listed[0]["lease_id"], json!(id));

    let stopped = host.run("daemon stop --json").await?.exits(0);
    assert_eq!(stopped.json::<Value>()?["type"], "shutting_down");
    host.stopped().await
}

#[tokio::test]
async fn exec_exits_with_what_became_of_the_command() -> TestResult {
    let host = Host::start().await?;
    let id = host.create("").await?;
    for (options, script, code, guest_code) in [
        ("", "echo out; echo err >&2; exit 0", 0, Some(0)),
        ("", "echo out; echo err >&2; exit 7", 1, Some(7)),
        (
            "--timeout-secs 1",
            "echo out; echo err >&2; sleep 30",
            124,
            None,
        ),
    ] {
        let done = host.exec(&id, options, script).await?;
        assert_eq!((done.code, done.stdout.as_str()), (Some(code), "out\n"));
        assert!(done.stderr.starts_with("err\n"), "{done:?}");
        assert_eq!(done.stderr == "err\n", code == 0, "{done:?}");

        let done = host.exec(&id, &format!("{options} --json"), script).await?;
        let result: ExecResult = done.exits(code).json()?;
        assert_eq!(result.exit_code.code(), code);
        assert_eq!(result.guest_exit_code, guest_code);
        assert_eq!(
            (result.stdout.as_str(), result.stderr.as_str()),
            ("out\n", "err\n")
        );
    }

    // What follows `--` belongs to the guest.
    let line = format!("exec --lease {id} --owner {OWNER} -- echo --json --lease");
    assert_eq!(host.run(&line).await?.exits(0).stdout, "--json --lease\n");
    let done = host.exec(&id, "--max-output-bytes 3", "echo long").await?;
    assert_eq!((done.code, done.stdout.as_str()), (Some(0), "lon"));
    assert!(done.stderr.contains("incomplete"), "{done:?}");

    // Output that cannot be written hides a success, but not how a command failed.
    for (script, code) in [("exit 0", 70), ("exit 7", 1)] {
        let mut command = host.gantry(["exec", "--lease", &id, "--owner", OWNER, "--json"]);
        command.args(["--", "/bin/sh", "-c", script]);
        let full = fs::OpenOptions::new().write(true).open("/dev/full")?;
        let status = command.stdout(full).stderr(Stdio::null()).status().await?;
        assert_eq!(status.code(), Some(code), "{script}");
    }

    let started = host.path("started");
    let script = format!("touch {}; sleep 30", started.display());
    let crash = async {
        eventually("command started", || Ok(started.exists())).await?;
        host.vmm.crash_guests();
        TestResult::Ok(())
    };
    let (done, crashed) = tokio::join!(host.exec(&id, "--json", &script), crash);
    crashed?;
    let result: ExecResult = done?.exits(3).json()?;
    assert_eq!(result.exit_code, GantryExitCode::Undetermined);
    Ok(())
}

#[tokio::test]
async fn secrets_come_from_the_environment_and_are_not_shown() -> TestResult {
    let host = Host::start().await?;
    let id = host.create("").await?;
    let script = "echo key=$API_KEY; echo $API_KEY >&2; test $API_KEY = hunter2-canary";
    for options in ["", "--json"] {
        let options = format!("--secret-env-from-env API_KEY {options}");
        let done = host.exec(&id, &options, script).await?;
        assert_eq!(done.code, Some(0), "{done:?}");
        assert!(done.stdout.contains("key=[REDACTED]"), "{done:?}");
        assert!(!format!("{done:?}").contains("hunter2"), "{done:?}");
    }

    let on = format!("--lease {id} --owner {OWNER} --secret-env-from-env API_KEY");
    let launch = async |options: &str| {
        let line = format!("gui-launch {on} {options}");
        let mut command = host.gantry(line.split_whitespace());
        finish(command.env("API_KEY", "hunter2-canary"), "").await
    };
    let launched: Value = launch("--json -- editor").await?.exits(0).json()?;
    assert_eq!(launched["pid"], 4242);
    assert_eq!(launched["desktop_state"], "desktop_ready");
    let launched = launch("--wait-ms 1 -- editor").await?.exits(0).stdout;
    assert!(launched.contains("PID 4242"), "{launched}");
    let refused = launch("--json -- refuse").await?.exits(1);
    assert!(!format!("{refused:?}").contains("hunter2"), "{refused:?}");
    let err: DaemonError = refused.json()?;
    assert!(err.message.contains("[REDACTED]"), "{err}");

    for operation in ["exec", "gui-launch"] {
        let missing =
            format!("{operation} {on} --secret-env-from-env NOT_SET_ANYWHERE --json -- x");
        let mut command = host.gantry(missing.split_whitespace());
        command.env("API_KEY", "hunter2-canary");
        let done = finish(&mut command, "").await?.exits(2);
        assert!(!format!("{done:?}").contains("hunter2"), "{done:?}");
        let err: DaemonError = done.json()?;
        assert_eq!(err.exit_code, GantryExitCode::Usage);
        assert!(err.message.contains("NOT_SET_ANYWHERE"), "{err}");

        for name in ["KEY=SAMPLE_MARKER", "=SAMPLE_MARKER", ""] {
            for options in [&["--json"][..], &[]] {
                let mut command = host.gantry([operation, "--lease", &id, "--owner", OWNER]);
                command
                    .args(["--secret-env-from-env", name])
                    .args(options)
                    .args(["--", "x"]);
                let done = finish(&mut command, "").await?.exits(2);
                assert!(!format!("{done:?}").contains("SAMPLE_MARKER"), "{done:?}");
                assert!(done.stderr.contains("not KEY=VALUE"), "{done:?}");
                if !options.is_empty() {
                    let err: DaemonError = done.json()?;
                    assert_eq!(err.exit_code, GantryExitCode::Usage);
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn create_passes_on_its_options_and_reuses_a_key() -> TestResult {
    let host = Host::start().await?;
    let options = "--key job --network mediated --vsock-cid 7 --display 800x600 \
                   --clone-policy allow-full-copy --vcpus 2 --memory-mib 128 --ttl-secs 300 \
                   --keep-on-fail-secs 60";
    let id = host.create(options).await?;
    let lease = host.inspect(&id).await?["lease"].take();
    for (field, value) in [
        ("owner", json!(OWNER)),
        ("idempotency_key", json!("job")),
        ("egress_mode", json!("mediated")),
        ("vcpus", json!(2)),
        ("memory_mib", json!(128)),
        // The default does not exceed the TTL.
        ("idle_timeout_secs", json!(300)),
        ("keep_on_fail_secs", json!(60)),
    ] {
        assert_eq!(lease[field], value, "{field}");
    }
    let boot_text = lease["config_fingerprint"]
        .as_str()
        .ok_or("no fingerprint")?;
    let kernel = host.path("images/k");
    for text in [
        kernel.to_str().ok_or("path")?,
        "800",
        "600",
        "allow-full-copy",
    ] {
        assert!(boot_text.contains(text), "no {text} in {boot_text}");
    }

    let line = format!("create --owner {OWNER} --os linux --boot-json boot.json {options}");
    let again = host.run(&line).await?.exits(0).stdout;
    assert!(again.starts_with(&format!("Reused lease {id}")), "{again}");
    // Another image under the same key.
    let mut other = boot();
    other["kernel_path"] = json!("/other");
    host.write("boot.json", other.to_string())?;
    host.run(&line).await?.exits(2);
    Ok(())
}

#[tokio::test]
async fn invalid_options_exit_2() -> TestResult {
    let host = Host::start().await?;
    host.write("boot.json", boot().to_string())?;
    host.write("bad.json", r#"{"kind": "floppy"}"#)?;
    let create = "create --owner o --os linux";
    let exec = "exec --lease l --owner o";
    for (line, problem) in [
        (create.to_owned(), "--template"),
        (
            format!("{create} --template t --boot-json boot.json"),
            "cannot be used with",
        ),
        (format!("{create} --template missing"), "missing"),
        (format!("{create} --boot-json bad.json"), "floppy"),
        (
            format!("{create} --boot-json boot.json --network mediated"),
            "--vsock-cid",
        ),
        (
            format!("{create} --boot-json boot.json --vsock-cid 7"),
            "--network mediated",
        ),
        (
            format!("{create} --boot-json boot.json --network mediated --vsock-cid 2"),
            "vsock_cid",
        ),
        (
            format!("{create} --boot-json boot.json --display qxl"),
            "1920x1080",
        ),
        (
            format!("{create} --boot-json boot.json --clone-policy copy"),
            "allow-full-copy",
        ),
        (
            format!("{create} --boot-json boot.json --vcpus 0"),
            "--vcpus",
        ),
        (format!("{exec} -- "), "ARGV"),
        (format!("{exec} --env =v -- true"), "K=V"),
        (format!("{exec} --timeout-secs 0 -- true"), "--timeout-secs"),
        (format!("{exec} --session tty -- true"), "interactive"),
        (
            "screenshot --lease l --owner o --name ../x".to_owned(),
            "../x",
        ),
        ("inspect".to_owned(), "--lease"),
    ] {
        // Before `--`, which would give the option to the guest.
        let (command, rest) = line.split_once(' ').unwrap_or((&line, ""));
        let done = host
            .run(&format!("{command} --json {rest}"))
            .await?
            .exits(2);
        let err: DaemonError = done.json()?;
        assert_eq!(err.exit_code, GantryExitCode::Usage, "{line}");
        assert!(err.message.contains(problem), "{line}: {err}");
        assert!(done.stderr.contains(problem), "{done:?}");
        assert!(host.run(&line).await?.exits(2).stdout.is_empty(), "{line}");
    }
    Ok(())
}

#[tokio::test]
async fn the_lease_of_another_owner_exits_77() -> TestResult {
    let host = Host::start().await?;
    let id = host.create("").await?;
    let on = format!("--lease {id} --owner someone-else --json");
    for line in [
        format!("inspect {on}"),
        format!("sync in {on} --from . --to /x"),
        format!("sync out {on} --from /x --to out"),
        format!("exec {on} -- true"),
        format!("gui-launch {on} -- true"),
        format!("screenshot {on} --name x"),
        format!("diff {on} --baseline . --guest-dir /x"),
        format!("destroy {on} --force"),
    ] {
        let err: DaemonError = host.run(&line).await?.exits(77).json()?;
        assert_eq!(err.exit_code, GantryExitCode::PolicyDenied, "{line}");
    }
    assert_eq!(host.inspect(&id).await?["vm_state"], "running");
    Ok(())
}
