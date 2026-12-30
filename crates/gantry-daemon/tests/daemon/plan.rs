use std::fs;
use std::path::Path;
use std::time::Duration;

use gantry_daemon::{
    AdmissionSource, DaemonConfig, DaemonRequest, DaemonResponse, DaemonServeInputs, PlanKind,
    PlannedRunStep, RunPlan, plan_lease, plan_run, read_message, resolve_daemon_plan,
    write_message,
};
use gantry_policy::{AdmissionMode, GantryConfig, TrustTier};
use gantry_vm::{AdmissionWrapper, GantryExitCode, LeaseStore};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::time::timeout;

use crate::support::{FakeGuest, Host, OWNER, TestResult, boot, sh, spec};

fn gantryd(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gantryd"));
    command
        .current_dir(dir)
        .env_remove("GANTRY_STATE_DIR")
        .env_remove("GANTRY_SOCKET")
        .kill_on_drop(true);
    command
}

#[tokio::test]
async fn daemon_plan_resolves_flags_environment_and_policy_without_starting() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let file = GantryConfig::starter("worker", TrustTier::Trusted, &["a/b".into()])?;
    fs::write(dir.join("gantry.toml"), file.to_toml_string()?)?;
    fs::write(dir.join("cede"), "")?;
    for (env_state, env_socket, flags, state, socket, source) in [
        (
            "",
            "",
            "",
            "/var/tmp/gantry",
            None,
            AdmissionSource::AutoFallbackHost,
        ),
        ("state", "", "", "state", None, AdmissionSource::AutoCede),
        (
            "state",
            "run/env.sock",
            "--config gantry.toml",
            "state",
            Some("run/env.sock"),
            AdmissionSource::Config,
        ),
        (
            "env",
            "run/env.sock",
            "--state-dir flag",
            "flag",
            None,
            AdmissionSource::AutoFallbackHost,
        ),
        (
            "env",
            "run/env.sock",
            "--socket run/flag.sock --config gantry.toml --admission direct",
            "env",
            Some("run/flag.sock"),
            AdmissionSource::Flag,
        ),
    ] {
        let installed = source == AdmissionSource::AutoCede;
        let cede = dir.join(if installed { "cede" } else { "missing" });
        let inputs = DaemonServeInputs {
            state_dir: dir.join(state),
            socket: socket.map(|name| dir.join(name)),
            templates_dir: Some(dir.join("images")),
            config: flags.contains("--config").then(|| dir.join("gantry.toml")),
            admission: (source == AdmissionSource::Flag).then_some(AdmissionMode::FallbackHost),
            cede_bin: cede.clone(),
        };
        let (config, socket, plan) = resolve_daemon_plan(&inputs)?;
        assert_eq!(plan.schema, "gantry.daemon-plan/v1");
        assert_eq!(plan.admission_source, source);
        assert_eq!(plan.cede_bin_installed, installed);
        assert_eq!(plan.state_dir, config.state_dir);
        assert_eq!(plan.socket, socket);
        assert_eq!(plan.templates_dir, dir.join("images"));
        assert_eq!(plan.config_path, inputs.config);
        let mode = match source {
            AdmissionSource::AutoCede | AdmissionSource::Config => AdmissionMode::Cede,
            AdmissionSource::AutoFallbackHost | AdmissionSource::Flag => {
                AdmissionMode::FallbackHost
            }
        };
        assert_eq!(config.admission, mode);
        assert_eq!(plan.admission, mode);
        let expected = format!("{}\n", serde_json::to_string_pretty(&plan)?);
        for print in ["--print-plan", "--print-configure"] {
            let mut cmd = gantryd(dir);
            cmd.env("GANTRY_STATE_DIR", env_state)
                .env("GANTRY_SOCKET", env_socket)
                .args(flags.split_whitespace())
                .args([print, "--templates-dir", "images", "--cede-bin"])
                .arg(&cede);
            let output = timeout(Duration::from_secs(10), cmd.output()).await??;
            assert!(output.status.success(), "{output:?}");
            assert_eq!(output.stderr, [] as [u8; 0]);
            assert_eq!(String::from_utf8(output.stdout)?, expected);
        }
        assert_eq!(fs::read_dir(dir)?.count(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn invalid_daemon_config_is_usage_even_with_an_admission_override() -> TestResult {
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("bad.toml"), "[host]\nmax_slots = 0")?;
    for file in ["bad.toml", "missing.toml"] {
        let output = gantryd(dir.path())
            .args([
                "--print-plan",
                "--state-dir",
                "state",
                "--admission",
                "cede",
                "--config",
                file,
            ])
            .output()
            .await?;
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, [] as [u8; 0]);
        assert!(String::from_utf8(output.stderr)?.contains(file));
        assert!(!dir.path().join("state").exists());
    }
    Ok(())
}

async fn planned(host: &Host, request: &Value) -> TestResult<Box<RunPlan>> {
    let mut stream = UnixStream::connect(host.config.state_dir.join("gantryd.sock")).await?;
    write_message(&mut stream, request).await?;
    // Check the entire response before deserialization can discard unexpected fields.
    let raw: Value = read_message(&mut stream, Some(Duration::from_secs(10))).await?;
    assert!(!raw.to_string().contains("secret-canary"));
    assert_eq!(raw["type"], "run_planned");
    let DaemonResponse::RunPlanned { plan } = serde_json::from_value(raw)? else {
        return Err("expected a run plan".into());
    };
    assert_eq!(plan.schema, "gantry.run-plan/v1");
    assert_eq!(
        LeaseStore::open_read_only(&host.config.state_dir).list(None)?,
        Vec::new()
    );
    assert!(!host.config.state_dir.join("runtime/planned-vm").exists());
    assert!(!host.config.state_dir.join("artifacts").exists());
    Ok(plan)
}

fn linux_template(host: &Host) -> TestResult {
    let template = host.config.templates_dir.join("linux");
    fs::create_dir_all(&template)?;
    fs::write(template.join("kernel"), "")?;
    fs::write(template.join("base.raw"), "")?;
    let manifest = json!({
        "schema": "gantry.template/v1", "os": "linux",
        "boot": {"kind": "linux-direct", "kernel_path": "kernel", "base_rootfs_path": "base.raw"},
        "sha256": {"kernel": "a".repeat(64), "base.raw": "b".repeat(64)},
    });
    fs::write(template.join("manifest.json"), manifest.to_string())?;
    Ok(())
}

#[tokio::test]
async fn linux_plans_match_the_lease_record_without_consuming_an_idempotency_key() -> TestResult {
    let host = Host::start_with(FakeGuest::default(), |cfg| {
        cfg.admission = AdmissionMode::Cede;
    })
    .await?;
    linux_template(&host)?;
    let mut input = json!({
        "owner": OWNER, "os": "linux", "idempotency_key": "next", "template": "linux",
        "vcpus": 2, "memory_mib": 1024, "ttl_secs": 600, "idle_timeout_secs": 300,
        "network": {"mode": "mediated", "vsock_cid": 5, "services": []},
    });
    let mut run = input.clone();
    run["schema"] = json!("gantry.run/v1");
    run["steps"] = json!([sh("true"), {"kind":"screenshot", "name":"done"}]);
    run["secret_env"] = json!({"Z":"secret-canary-z", "A":"secret-canary-a"});
    run["workspace_in"] = json!(host.path("in"));
    run["workspace_out"] = json!(host.path("out"));
    run["compute_diff"] = json!(true);
    let request = json!({"type":"plan_run", "spec": run});
    let plan = planned(&host, &request).await?;
    assert_eq!(planned(&host, &request).await?, plan);
    assert_eq!(plan.kind, PlanKind::Run);
    assert_eq!(plan.secret_env_keys, ["A", "Z"]);
    assert!(
        matches!(&plan.steps[0], PlannedRunStep::Exec {cwd: Some(dir), ..} if dir == &plan.guest_workspace)
    );
    assert_eq!(plan.egress_mode, "mediated");
    assert_eq!(plan.effective_memory_limit_mib, 1536);
    assert_eq!(
        plan.admission,
        AdmissionWrapper::Cede {
            need_mib: 1536,
            limit_mib: 1536,
            wait_secs: 30
        }
    );
    assert_eq!(plan.vmm_launch.program, host.config.cede_bin);
    let payload = plan
        .vmm_launch
        .cloud_hypervisor_config
        .as_ref()
        .ok_or("missing VM config")?;
    assert_eq!(payload["vsock"]["cid"], 5);
    assert_eq!(payload["disks"][0]["image_type"], "Raw");
    assert_eq!(
        payload["disks"][0]["path"],
        json!(host.path("state/runtime/planned-vm/rootfs.raw"))
    );
    assert!(payload.get("net").is_none());
    assert!(!host.path("out").exists());

    input["type"] = json!("plan_lease");
    let lease_plan = planned(&host, &input).await?;
    assert_eq!(lease_plan.kind, PlanKind::Lease);
    assert!(lease_plan.steps.is_empty() && lease_plan.secret_env_keys.is_empty());
    assert_eq!(lease_plan.vmm_launch, plan.vmm_launch);
    assert_eq!(lease_plan.config_fingerprint, plan.config_fingerprint);
    assert_eq!(lease_plan.image_digest, plan.image_digest);
    assert!(plan.image_digest.is_some());
    input["os"] = json!("windows");
    let error = host.refused(input.clone()).await?;
    assert_eq!(error.exit_code, GantryExitCode::Usage);
    assert!(error.message.contains("template `linux` is for Linux"));
    input["os"] = json!("linux");
    input["type"] = json!("create_lease");
    input["boot"] = Value::Null;
    let (lease, created) = host.create(input).await?;
    assert!(created);
    assert_eq!(lease.backend, plan.backend);
    assert_eq!(
        lease.config_fingerprint.as_ref(),
        Some(&plan.config_fingerprint)
    );
    assert_eq!(lease.image_digest, plan.image_digest);
    assert_eq!(
        lease.runtime_dir.parent(),
        Some(host.path("state/runtime").as_path())
    );
    host.request(json!({"type":"destroy_lease", "owner":OWNER, "lease_id":lease.lease_id}))
        .await?;
    host.stop().await
}

#[tokio::test]
async fn windows_steps_and_qemu_devices_follow_the_boot_spec() -> TestResult {
    let host = Host::start_with(FakeGuest::default(), |cfg| cfg.guest_workspace = None).await?;
    let steps = json!([
        {"kind":"gui_launch", "argv":["editor"], "wait_ms":10},
        {"kind":"exec", "argv":["check"], "timeout_secs":5, "cwd":r"C:\tools",
         "env":{"LANG":"en"}, "allow_nonzero":true},
        {"kind":"screenshot", "name":"result", "source":"host"},
    ]);
    let mut run = spec(
        steps,
        json!({
            "os":"windows", "workspace_in":host.path("source"),
            "display":{"kind":"virtual-console", "width":1280, "height":720},
            "boot":{"kind":"qemu-uefi", "base_disk_path":"/disk", "base_nvram_path":"/nvram",
                "ovmf_code_path":"/ovmf", "secure_boot":true, "hyperv_enlightenments":true},
        }),
    );
    for tpm in [false, true] {
        run["boot"]["base_tpm_dir"] = json!(tpm.then_some("/base-tpm"));
        let plan = planned(&host, &json!({"type":"plan_run", "spec":run})).await?;
        assert_eq!(plan.guest_workspace, r"C:\workspace");
        let steps = serde_json::to_value(&plan.steps)?;
        assert_eq!(steps[0]["cwd"], r"C:\workspace");
        assert_eq!(steps[1], run["steps"][1]);
        assert_eq!(steps[2], run["steps"][2]);
        assert_eq!(plan.admission, AdmissionWrapper::Direct);
        assert_eq!(plan.vmm_launch.program, Path::new("qemu-system-x86_64"));
        assert!(plan.vmm_launch.cloud_hypervisor_config.is_none());
        let args = &plan.vmm_launch.argv;
        assert_eq!(args[1], "planned-vm");
        assert!(args.iter().any(|s| s == "virtio-vga,xres=1280,yres=720"));
        assert_eq!(args.iter().any(|s| s.ends_with("/swtpm.sock")), tpm);
        assert!(
            args.iter()
                .any(|s| s.contains("/runtime/planned-vm/disk.qcow2"))
        );
    }
    host.stop().await
}

#[tokio::test]
async fn plan_errors_use_the_live_validation_and_leave_no_lease() -> TestResult {
    let host = Host::start().await?;
    let network = json!({
        "mode":"filtered", "tap_device":"tap0", "guest_ip":"10.0.0.2",
        "host_ip":"10.0.0.1", "allow_host_dns":false,
    });
    let mut run = spec(json!([sh("true")]), json!({"network":network}));
    let live = host.refused(json!({"type":"run","spec":run})).await?;
    let lease = json!({
        "type":"plan_lease", "owner":OWNER, "os":"linux", "boot":boot(),
        "vcpus":1, "memory_mib":64, "ttl_secs":600, "idle_timeout_secs":300, "network":network,
    });
    for request in [json!({"type":"plan_run","spec":run}), lease.clone()] {
        let err = host.refused(request).await?;
        assert_eq!(err.exit_code, GantryExitCode::PolicyDenied);
        assert_eq!(err.message, live.message);
    }
    let mut invalid = lease;
    invalid["misspelled_limit"] = json!(20);
    assert!(serde_json::from_value::<DaemonRequest>(invalid).is_err());

    run["network"] = json!({"mode":"none"});
    for key in ["workspace_in", "workspace_out"] {
        run[key] = json!("relative");
        let err = host.refused(json!({"type":"plan_run", "spec":run})).await?;
        assert_eq!(err.exit_code, GantryExitCode::Usage);
        assert!(err.message.contains("must be absolute"));
        run[key] = Value::Null;
    }
    run["os"] = json!("mac-os");
    run["boot"] =
        json!({"kind":"mac-os-vz", "bundle_path":"/bundle", "auxiliary_storage_path":"/aux"});
    let err = host.refused(json!({"type":"plan_run", "spec":run})).await?;
    assert_eq!(err.exit_code, GantryExitCode::InfraFailed);
    assert_eq!(
        LeaseStore::open_read_only(&host.config.state_dir).list(None)?,
        Vec::new()
    );
    host.stop().await
}

#[test]
fn standalone_planning_needs_no_state_or_images() -> TestResult {
    let dir = tempfile::tempdir()?;
    let config = DaemonConfig::new(dir.path().join("absent"));
    // A plan must not inspect or empty an existing destination.
    fs::write(dir.path().join("keep"), "untouched")?;
    let run = serde_json::from_value(spec(
        json!([sh("true")]),
        json!({"workspace_out": dir.path()}),
    ))?;
    let plan = plan_run(&config, &run)?;
    assert_eq!(plan.backend, "cloud-hypervisor");
    assert_eq!(plan.guest_workspace, "/workspace");
    assert!(matches!(
        plan.steps[0],
        PlannedRunStep::Exec { cwd: None, .. }
    ));
    let input = serde_json::from_value(json!({
        "owner":OWNER, "os":"linux", "boot":boot(), "vcpus":1, "memory_mib":64,
        "ttl_secs":600, "idle_timeout_secs":300,
    }))?;
    let lease = plan_lease(&config, &input)?;
    assert_eq!(lease.vmm_launch, plan.vmm_launch);
    assert_eq!(fs::read_to_string(dir.path().join("keep"))?, "untouched");
    assert!(!config.state_dir.exists());
    Ok(())
}
