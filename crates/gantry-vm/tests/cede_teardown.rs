#![cfg(target_os = "linux")]
//! A VM launched through Cede keeps its disk until its Cede job is proven to have stopped.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, DisplaySpec, GuestOs,
    GuestWorkload, NetworkSpec, QemuDesktopBackend, VmBackend, VmError, VmHandle, VmRuntimeState,
    VmSpec, pid_matches_live_process, terminate_verified_pid,
};
use serde_json::{Value, json};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const JOB: &str = "889305f0-0e5f-45f9-9bd9-650ea37ee003";
const CEDE: AdmissionWrapper = AdmissionWrapper::Cede {
    need_mib: 512,
    limit_mib: 1024,
    wait_secs: 0,
};

/// Stands in for Cede. Keeps its state beside itself, and appends what happens to `events`:
///
/// - `run` starts the VMM in its own session, as the Cede service would, and exits 300 ms after the
///   VMM has. On `SIGTERM` it exits at once and leaves the VMM running, like the real client.
/// - `cancel` sends the VMM `SIGTERM` and returns without waiting.
/// - `inspect` reports on the VMM, or prints the file `inspect` if there is one.
///
/// `config.json` selects faults.
const FAKE_CEDE: &str = r#"#!/usr/bin/env python3
import json, os, signal, subprocess, sys, time
signal.alarm(60)  # do not outlive a failed test
here = os.path.dirname(os.path.abspath(sys.argv[0]))
at = lambda name: os.path.join(here, name)
def event(text):
    with open(at("events"), "a") as f:
        f.write(text + "\n")
def alive(pid):
    if pid is None or pid <= 1 or pid >= 2**31:
        return False
    try:
        with open(f"/proc/{pid}/stat") as f:
            return ") Z " not in f.read()
    except OSError:
        return False
with open(at("config.json")) as f:
    config = json.load(f)
command, job = sys.argv[1], "889305f0-0e5f-45f9-9bd9-650ea37ee003"
def vmm_pid():
    try:
        with open(at("vmm.pid")) as f:
            return int(f.read())
    except OSError:
        return None
if command == "run" and "--help" in sys.argv:
    event("help")
    print("Options:\n      --need-mib <NEED_MIB>  Estimate\n  -h, --help  Print help")
elif command == "run":
    def on_term(*_):
        event("run got SIGTERM")
        os._exit(143)
    signal.signal(signal.SIGTERM, on_term)
    noise = "noise " * 200 + "\n"
    sys.stderr.write(noise * config.get("noise", 0))
    if "fail_before_receipt" in config:
        sys.exit(config["fail_before_receipt"])
    if config.get("receipt", True):
        sys.stderr.write(f"cede: receipt {job}\n")
        sys.stderr.write("cede: receipt a-later-line\n")
    sys.stderr.write(noise * config.get("noise", 0))
    sys.stderr.flush()
    if "refuse" in config:
        sys.exit(config["refuse"])
    vmm = subprocess.Popen(sys.argv[sys.argv.index("--") + 1:], start_new_session=True)
    with open(at("vmm.pid.tmp"), "w") as f:
        f.write(str(vmm.pid))
    os.rename(at("vmm.pid.tmp"), at("vmm.pid"))
    if config.get("lose_service"):
        while not os.path.exists(at("lose-service")):
            time.sleep(0.01)
        event("run lost the service")
        sys.exit(1)
    code = vmm.wait()
    event("vmm exited")
    while config.get("client_hangs"):
        time.sleep(1)
    time.sleep(0.3)
    event("run exits; disk " + ("present" if os.path.exists(config["disk"]) else "deleted"))
    sys.exit(code if code >= 0 else 128 - code)
elif command == "cancel":
    event("cancel " + " ".join(sys.argv[2:]))
    pid = vmm_pid()
    if config.get("cancel_fails") or not alive(pid):
        sys.exit(f"cede: Workload {job} already finished. Nothing cancelled.")
    os.kill(pid, signal.SIGTERM)
elif command == "inspect":
    assert sys.argv[2:] == [job, "--json"], sys.argv
    if os.path.exists(at("inspect")):
        with open(at("inspect")) as f:
            print(f.read())
        sys.exit(config.get("inspect_exit", 0))
    running = alive(vmm_pid())
    event("inspect says " + ("running" if running else "completed"))
    outcome = {"kind": "uncollected"} if running else {"kind": "signaled", "signal": 15}
    view = {"stale": False, "state": "running" if running else "completed"}
    print(json.dumps({"schema": 3, "outcome": outcome, "view": view}))
"#;

/// Stands in for Cloud Hypervisor, QEMU and swtpm. Exits when asked to on its control socket,
/// unless a file `hang` is beside it. On `SIGTERM` it takes 300 ms to exit, as if flushing its disk.
const FAKE_DAEMON: &str = r#"#!/usr/bin/env python3
import os, re, signal, socket, sys, time
signal.alarm(60)  # do not outlive a failed test
name = os.path.basename(sys.argv[0])
here = os.path.dirname(sys.argv[0])
def event(text):
    with open(os.path.join(here, "events"), "a") as f:
        f.write(f"{name} {text}\n")
def on_term(*_):
    time.sleep(0.3)
    event("stopped by SIGTERM")
    os._exit(0)
signal.signal(signal.SIGTERM, on_term)
def asked_to_exit():
    if not os.path.exists(os.path.join(here, "hang")):
        event("shut down")
        os._exit(0)
path = re.search(r"/[^,= ]*/(ch-api|qmp|swtpm)\.sock", " ".join(sys.argv[1:])).group()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(4)
status = "500 Error" if os.path.exists(os.path.join(here, "fail-create")) else "204 No Content"
while True:
    conn, _ = s.accept()
    stream = conn.makefile("rb")
    if "qmp" in path:
        try:
            conn.sendall(b'{"QMP": {}}\r\n')
            for command in stream:
                conn.sendall(b'{"return": {}}\r\n')
                if b"quit" in command:
                    asked_to_exit()
        except OSError:
            pass  # a readiness probe disconnects at once
    request = stream.readline().decode() if "ch-api" in path else ""
    if request:
        size = 0
        while (header := stream.readline().strip().lower()):
            if header.startswith(b"content-length:"):
                size = int(header.split(b":")[1])
        stream.read(size)
        conn.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n".encode())
        # Like the real one, `vm.shutdown` stops the guest but not the VMM.
        if "vmm.shutdown" in request:
            asked_to_exit()
    stream.close()
    conn.close()
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Driver {
    CloudHypervisor,
    Qemu,
}

const DRIVERS: [Driver; 2] = [Driver::CloudHypervisor, Driver::Qemu];

/// A temporary host with fake programs, and the VM it boots.
struct FakeHost {
    dir: tempfile::TempDir,
    driver: Driver,
    backend: Box<dyn VmBackend>,
    spec: VmSpec,
}

impl FakeHost {
    fn new(driver: Driver, config: Value) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let path = dir.path();
        install(path, "cede", FAKE_CEDE)?;
        for name in ["fake-vmm", "fake-swtpm"] {
            install(path, name, FAKE_DAEMON)?;
        }
        let create_last_arg = "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n";
        install(path, "fake-qemu-img", create_last_arg)?;
        for name in ["base.raw", "nvram.fd", "events"] {
            fs::write(path.join(name), b"")?;
        }
        fs::create_dir(path.join("base-tpm"))?;
        let (boot, disk) = match driver {
            Driver::CloudHypervisor => (
                BootSpec::LinuxDirect {
                    kernel_path: path.join("vmlinux"),
                    initramfs_path: None,
                    base_rootfs_path: path.join("base.raw"),
                    extra_cmdline: String::new(),
                },
                "rootfs.raw",
            ),
            Driver::Qemu => (
                BootSpec::QemuUefi {
                    base_disk_path: path.join("base.qcow2"),
                    ovmf_code_path: path.join("ovmf.fd"),
                    base_nvram_path: path.join("nvram.fd"),
                    base_tpm_dir: Some(path.join("base-tpm")),
                    secure_boot: false,
                    hyperv_enlightenments: false,
                },
                "disk.qcow2",
            ),
        };
        let runtime_dir = path.join("run");
        let mut config = config;
        config["disk"] = json!(runtime_dir.join(disk));
        fs::write(path.join("config.json"), config.to_string())?;
        let spec = VmSpec {
            vm_id: "vm-1".to_owned(),
            os: GuestOs::Linux,
            vcpus: NonZeroU32::MIN,
            memory_mib: NonZeroU32::new(512).ok_or("zero memory")?,
            runtime_dir,
            boot,
            network: NetworkSpec::None,
            display: DisplaySpec::None,
            clone_policy: ClonePolicy::AllowFullCopy,
            admission: CEDE,
            virtio_fs_socket: None,
            workload: GuestWorkload {
                entrypoint: vec!["/bin/true".to_owned()],
                env: BTreeMap::new(),
                secret_env: BTreeMap::new(),
            },
        };
        let backend = backend(driver, path, &path.join("cede"));
        Ok(Self {
            dir,
            driver,
            backend,
            spec,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A backend that shares no memory with the first, as a restarted daemon would have.
    fn restarted(&self) -> Box<dyn VmBackend> {
        backend(self.driver, self.dir.path(), &self.path("cede"))
    }

    async fn boot(&self) -> TestResult<VmHandle> {
        let mut handle = self.backend.prepare(&self.spec).await?;
        self.backend.boot(&mut handle, &self.spec).await?;
        Ok(handle)
    }

    /// Prepares and boots a VM that must fail to boot.
    async fn fail_boot(&self) -> TestResult<(VmHandle, String)> {
        let mut handle = self.backend.prepare(&self.spec).await?;
        let booted = self.backend.boot(&mut handle, &self.spec).await;
        Ok((handle, booted.err().ok_or("booted")?.to_string()))
    }

    fn marker(&self) -> TestResult<Value> {
        let raw = fs::read(self.spec.runtime_dir.join(".instance.json"))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    fn events(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.path("events"))?)
    }

    fn vmm_is_running(&self) -> TestResult<bool> {
        let pid = fs::read_to_string(self.path("vmm.pid"))?;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        Ok(!stat.is_empty() && !stat.contains(") Z "))
    }
}

impl Drop for FakeHost {
    /// Stops a VMM that a test left running on purpose.
    fn drop(&mut self) {
        let Ok(raw) = fs::read_to_string(self.path("vmm.pid")) else {
            return;
        };
        let pid = raw.trim();
        if pid.parse::<i32>().is_ok_and(|pid| pid > 1)
            && proc_cmdline_contains(pid, self.dir.path())
        {
            let _ = Command::new("kill").args(["-KILL", pid]).output();
        }
    }
}

fn proc_cmdline_contains(pid: &str, dir: &Path) -> bool {
    let needle = dir.as_os_str().as_encoded_bytes();
    !needle.is_empty()
        && fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|cmdline| cmdline.windows(needle.len()).any(|chunk| chunk == needle))
}

fn backend(driver: Driver, dir: &Path, cede: &Path) -> Box<dyn VmBackend> {
    let vmm = dir.join("fake-vmm");
    match driver {
        Driver::CloudHypervisor => {
            Box::new(CloudHypervisorBackend::new(vmm).with_cede_binary(cede))
        }
        Driver::Qemu => Box::new(
            QemuDesktopBackend::new(vmm, dir.join("fake-qemu-img"), dir.join("fake-swtpm"))
                .with_cede_binary(cede),
        ),
    }
}

fn install(dir: &Path, name: &str, script: &str) -> TestResult {
    let (source, path) = (dir.join("script"), dir.join(name));
    fs::write(&source, script)?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
    // Let `cp` create the file. If this process wrote it, a child forked by another test could
    // hold it open for writing, and running it would fail with "Text file busy".
    assert!(
        Command::new("cp")
            .arg(&source)
            .arg(&path)
            .status()?
            .success()
    );
    Ok(())
}

fn assert_swtpm_stopped(host: &FakeHost, handle: &VmHandle) -> TestResult {
    let Some(aux_pid) = handle.aux_pid else {
        assert_eq!(host.driver, Driver::CloudHypervisor);
        return Ok(());
    };
    assert!(!pid_matches_live_process(
        aux_pid,
        handle.aux_pid_start_ticks
    ));
    assert!(host.events()?.contains("fake-swtpm stopped by SIGTERM"));
    Ok(())
}

#[tokio::test]
async fn noisy_job_is_recorded_and_shuts_down_without_a_cancel() -> TestResult {
    for driver in DRIVERS {
        // About 240 KB before the receipt line and again after it. A pipe holds 64 KiB.
        let host = FakeHost::new(driver, json!({"noise": 200}))?;
        let handle = host.boot().await?;
        assert_eq!(handle.cede_job_id.as_deref(), Some(JOB));
        let marker = host.marker()?;
        assert_eq!(marker["cede_job_id"], JOB);
        assert_eq!(marker["pid"].as_u64(), handle.pid.map(u64::from));
        assert!(marker.get("cede_job_pending").is_none(), "{marker}");

        host.backend.destroy(&handle).await?;
        let events = host.events()?;
        assert!(events.contains("fake-vmm shut down"), "{events}");
        assert!(events.contains("run exits; disk present"), "{events}");
        assert!(!events.contains("cancel"), "{events}");
        assert!(!events.contains("run got SIGTERM"), "{events}");
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn hung_vm_is_cancelled_and_its_disk_outlives_the_client() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        fs::write(host.path("hang"), b"")?;
        let handle = host.boot().await?;
        host.backend.destroy(&handle).await?;

        let events = host.events()?;
        let position = |text: &str| events.find(text).ok_or(format!("no {text:?} in {events}"));
        let cancelled = position(&format!("cancel {JOB}"))?;
        let vmm_exited = position("fake-vmm stopped by SIGTERM")?;
        let client_exited = position("run exits; disk present")?;
        assert!(cancelled < vmm_exited && vmm_exited < client_exited);
        assert!(!events.contains("run got SIGTERM"), "{events}");
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn restarted_daemon_cancels_the_job_and_waits_for_it() -> TestResult {
    for driver in DRIVERS {
        for client_alive in [true, false] {
            let host = FakeHost::new(driver, json!({}))?;
            let handle = host.boot().await?;
            if !client_alive {
                let client = handle.pid.ok_or("no pid")?;
                let _ = terminate_verified_pid(client, handle.pid_start_ticks).await;
                assert!(host.vmm_is_running()?);
            }
            let restarted = host.restarted();
            // The job counts, not its client.
            assert_eq!(restarted.inspect(&handle).await?, VmRuntimeState::Running);
            assert!(restarted.prepare(&host.spec).await.is_err());
            assert!(handle.primary_disk_path.exists());

            let saved: VmHandle = serde_json::from_slice(&serde_json::to_vec(&handle)?)?;
            restarted.destroy(&saved).await?;
            let events = host.events()?;
            assert!(events.contains(&format!("cancel {JOB}")), "{events}");
            assert!(events.contains("inspect says completed"), "{events}");
            assert!(!host.vmm_is_running()?);
            assert!(!handle.primary_disk_path.exists());
            assert_eq!(restarted.inspect(&handle).await?, VmRuntimeState::Stopped);
            assert_swtpm_stopped(&host, &handle)?;
            // Cancelling a finished job fails, which must not matter.
            restarted.destroy(&saved).await?;
        }
    }
    Ok(())
}

/// Destroys a VM whose client is gone, while `cede inspect` prints `report`.
async fn destroy_unowned(
    driver: Driver,
    report: &str,
    config: Value,
    cede: Option<&str>,
) -> TestResult<(Result<(), VmError>, bool)> {
    let host = FakeHost::new(driver, config)?;
    fs::write(host.path("inspect"), report)?;
    let mut handle = host.backend.prepare(&host.spec).await?;
    handle.cede_job_id = Some(JOB.to_owned());
    let backend = backend(driver, host.dir.path(), &host.path(cede.unwrap_or("cede")));
    let destroyed = backend.destroy(&handle).await;
    Ok((destroyed, handle.primary_disk_path.exists()))
}

fn unowned_inspect_cases() -> Vec<(&'static str, bool, String, Value, Option<&'static str>)> {
    let rep = |stale: Value, state: &str, outcome: Value| {
        json!({"schema": 3, "outcome": outcome, "view": {"stale": stale, "state": state}})
            .to_string()
    };
    let ex = || json!({"kind": "exited", "code": 0});
    let unc = || json!({"kind": "uncollected"});
    let no = || json!(false);
    let done = rep(no(), "completed", ex());
    let sig = json!({"kind": "signaled", "signal": 15});
    let q = json!({"kind": "queued"});
    let can = json!({"kind": "cancelled"});
    let ok = |n, r| (n, true, r, json!({}), None);
    let err = |n, r| (n, false, r, json!({}), None);
    vec![
        ok("exited", done.clone()),
        ok("signaled", rep(no(), "completed", sig)),
        err("running", rep(no(), "running", unc())),
        err("queued", rep(no(), "queued", q)),
        err("cancel pending", rep(no(), "cancel_pending", unc())),
        err("running, but exited", rep(no(), "running", ex())),
        err("unknown", rep(no(), "unknown", unc())),
        err("new state", rep(no(), "paused", ex())),
        err("stale", rep(json!(true), "completed", ex())),
        err("no staleness", rep(json!(null), "completed", ex())),
        err("uncollected", rep(no(), "completed", unc())),
        err("no outcome", rep(no(), "completed", json!(null))),
        err("empty outcome", rep(no(), "completed", json!({"kind": ""}))),
        err("odd outcome", rep(no(), "completed", json!({"kind": 1}))),
        err("never started", rep(no(), "cancelled", can)),
        err("not JSON", "cede: oops".to_owned()),
        err("empty", String::new()),
        (
            "failed inspect",
            false,
            done.clone(),
            json!({"inspect_exit": 1}),
            None,
        ),
        ("no cede", false, done, json!({}), Some("missing-cede")),
    ]
}

#[tokio::test]
async fn unowned_job_is_stopped_only_if_inspect_proves_it() -> TestResult {
    let cases = unowned_inspect_cases();
    // Each refusal takes the whole polling time, so run them together.
    let mut running = Vec::new();
    for driver in DRIVERS {
        for (name, stopped, report, config, cede) in cases.clone() {
            running.push((
                format!("{driver:?} {name}"),
                stopped,
                std::thread::spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    let result = runtime.map_err(Into::into).and_then(|runtime| {
                        runtime.block_on(destroy_unowned(driver, &report, config, cede))
                    });
                    result.map_err(|err| err.to_string())
                }),
            ));
        }
    }
    for (name, stopped, case) in running {
        let (destroyed, has_disk) = case.join().map_err(|_| "a case panicked")??;
        assert_eq!(destroyed.is_ok(), stopped, "{name}: {destroyed:?}");
        assert_eq!(has_disk, !stopped, "{name}");
        if let Err(err) = destroyed {
            assert!(
                err.to_string().contains("may still be running"),
                "{name}: {err}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn sigterm_to_cede_client_does_not_prove_the_vm_stopped() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let handle = host.boot().await?;
        let client_pid = handle.pid.ok_or("no pid")?;
        let client = client_pid.to_string();
        assert!(i32::try_from(client_pid).is_ok_and(|p| p > 1));
        assert!(pid_matches_live_process(client_pid, handle.pid_start_ticks));
        assert!(proc_cmdline_contains(&client, host.dir.path()));
        assert!(
            Command::new("kill")
                .args(["-TERM", &client])
                .status()?
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let stat = fs::read_to_string(format!("/proc/{client}/stat")).unwrap_or_default();
            let client_gone = stat.is_empty() || stat.contains(") Z ");
            if client_gone && host.events()?.contains("run got SIGTERM") {
                break;
            }
            assert!(Instant::now() < deadline, "the client never exited");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(host.vmm_is_running()?);
        assert_eq!(
            host.backend.inspect(&handle).await?,
            VmRuntimeState::Running
        );

        host.backend.destroy(&handle).await?;
        let events = host.events()?;
        assert!(events.contains(&format!("cancel {JOB}")), "{events}");
        assert!(events.contains("inspect says completed"), "{events}");
        assert!(events.contains("fake-vmm stopped by SIGTERM"), "{events}");
        assert!(!host.vmm_is_running()?);
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn client_that_lost_the_service_does_not_prove_that_the_vm_stopped() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({"lose_service": true}))?;
        let handle = host.boot().await?;
        fs::write(host.path("lose-service"), b"")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !host.events()?.contains("run lost the service") {
            assert!(Instant::now() < deadline, "the client never exited");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            host.backend.inspect(&handle).await?,
            VmRuntimeState::Running
        );
        assert!(host.vmm_is_running()?);

        host.backend.destroy(&handle).await?;
        let events = host.events()?;
        assert!(events.contains(&format!("cancel {JOB}")), "{events}");
        assert!(!host.vmm_is_running()?);
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn hung_client_is_killed_but_only_inspect_releases_the_disk() -> TestResult {
    let host = FakeHost::new(Driver::CloudHypervisor, json!({"client_hangs": true}))?;
    let handle = host.boot().await?;
    let live =
        json!({"outcome": {"kind": "uncollected"}, "view": {"stale": false, "state": "running"}});
    fs::write(host.path("inspect"), live.to_string())?;
    let error = host
        .backend
        .destroy(&handle)
        .await
        .err()
        .ok_or("destroyed")?;
    assert!(
        error.to_string().contains("may still be running"),
        "{error}"
    );
    assert!(handle.primary_disk_path.exists());
    assert_eq!(host.marker()?["cede_job_id"], JOB);
    assert!(!host.events()?.contains("run got SIGTERM"));

    // The same handle can be destroyed once Cede reports the end of the job.
    fs::remove_file(host.path("inspect"))?;
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn failed_boot_cancels_the_job_before_forgetting_it() -> TestResult {
    let host = FakeHost::new(Driver::CloudHypervisor, json!({}))?;
    fs::write(host.path("fail-create"), b"")?;
    let (handle, error) = host.fail_boot().await?;
    assert!(error.contains("500"), "{error}");
    let events = host.events()?;
    assert!(events.contains(&format!("cancel {JOB}")), "{events}");
    assert!(events.contains("run exits; disk present"), "{events}");
    assert!(!events.contains("run got SIGTERM"), "{events}");
    assert_eq!((handle.pid, &handle.cede_job_id), (None, &None));
    assert_eq!(host.marker()?["cede_job_id"], json!(null));
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn failed_boot_keeps_the_id_of_a_job_that_may_still_run() -> TestResult {
    let host = FakeHost::new(
        Driver::CloudHypervisor,
        json!({"cancel_fails": true, "client_hangs": true}),
    )?;
    fs::write(host.path("fail-create"), b"")?;
    let (mut handle, error) = host.fail_boot().await?;
    assert!(error.contains("cleanup failed"), "{error}");
    assert!(host.vmm_is_running()?);
    assert_eq!(handle.cede_job_id.as_deref(), Some(JOB));
    assert_eq!(host.marker()?["cede_job_id"], JOB);
    assert!(handle.primary_disk_path.exists());
    assert!(host.backend.boot(&mut handle, &host.spec).await.is_err());
    assert_eq!(handle.cede_job_id.as_deref(), Some(JOB));
    Ok(())
}

#[tokio::test]
async fn refused_job_leaves_a_vm_that_can_boot_again() -> TestResult {
    let refused = |state: &str| {
        json!({"outcome": {"kind": state}, "view": {"stale": false, "state": state}}).to_string()
    };
    for driver in DRIVERS {
        // Deferred, failed to launch, and rejected before it had an ID.
        for (config, report) in [
            (json!({"refuse": 75}), None),
            (json!({"refuse": 1}), Some(refused("launch_failed"))),
            (json!({"fail_before_receipt": 1, "noise": 1}), None),
        ] {
            let host = FakeHost::new(driver, config.clone())?;
            if let Some(report) = report {
                fs::write(host.path("inspect"), report)?;
            }
            let (mut handle, error) = host.fail_boot().await?;
            assert!(error.contains("noise") || error.contains(JOB), "{error}");
            assert!(!error.contains("cleanup failed"), "{error}");
            assert_eq!((handle.pid, &handle.cede_job_id), (None, &None));
            assert!(host.marker()?.get("cede_job_pending").is_none());

            let disk = json!({"disk": handle.primary_disk_path});
            fs::write(host.path("config.json"), disk.to_string())?;
            let _ = fs::remove_file(host.path("inspect"));
            host.backend.boot(&mut handle, &host.spec).await?;
            host.backend.destroy(&handle).await?;
            assert!(!handle.primary_disk_path.exists(), "{config}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn job_that_never_reported_its_id_keeps_the_disk() -> TestResult {
    let host = FakeHost::new(Driver::CloudHypervisor, json!({"receipt": false}))?;
    let (handle, error) = host.fail_boot().await?;
    assert!(error.contains("no receipt ID"), "{error}");
    assert!(error.contains("may still be running"), "{error}");
    assert!(host.vmm_is_running()?);
    assert!(handle.pid.is_some());
    assert_eq!(host.marker()?["cede_job_pending"], true);

    // Neither this daemon nor a restarted one can prove that the VMM has stopped.
    let restarted = host.restarted();
    for backend in [&host.backend, &restarted] {
        assert!(backend.destroy(&handle).await.is_err());
        assert!(backend.prepare(&host.spec).await.is_err());
        assert!(handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn direct_launch_never_needs_cede() -> TestResult {
    for driver in DRIVERS {
        let mut host = FakeHost::new(driver, json!({}))?;
        host.spec.admission = AdmissionWrapper::Direct;
        host.backend = backend(driver, host.dir.path(), &host.path("missing-cede"));
        let handle = host.boot().await?;
        assert_eq!(handle.cede_job_id, None);
        assert_eq!(
            host.backend.inspect(&handle).await?,
            VmRuntimeState::Running
        );
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
        assert_eq!(
            host.backend.inspect(&handle).await?,
            VmRuntimeState::Stopped
        );
    }
    Ok(())
}

#[tokio::test]
async fn run_flags_are_probed_once_and_absent_without_cede() -> TestResult {
    let host = FakeHost::new(Driver::Qemu, json!({}))?;
    let vmm = host.path("fake-vmm");
    let backend = CloudHypervisorBackend::new(&vmm).with_cede_binary(host.path("cede"));
    assert!(backend.cede_run_supports("--need-mib").await);
    assert!(backend.clone().cede_run_supports("--help").await);
    assert!(!backend.cede_run_supports("--need").await);
    assert_eq!(host.events()?, "help\n");

    let missing = QemuDesktopBackend::new(&vmm, &vmm, &vmm).with_cede_binary(host.path("missing"));
    assert!(!missing.cede_run_supports("--need-mib").await);
    // Cede can be installed later.
    install(host.dir.path(), "missing", FAKE_CEDE)?;
    assert!(missing.cede_run_supports("--need-mib").await);
    Ok(())
}

#[test]
fn handle_saved_before_job_ids_still_loads() -> TestResult {
    let old = json!({
        "vm_id": "vm-1", "backend": "test", "os": "linux", "runtime_dir": "/run/vm",
        "primary_disk_path": "/run/vm/disk", "control_socket_path": "/run/vm/sock",
        "pid": 1, "aux_pid": null,
    });
    let handle: VmHandle = serde_json::from_value(old)?;
    assert_eq!(handle.cede_job_id, None);
    Ok(())
}
