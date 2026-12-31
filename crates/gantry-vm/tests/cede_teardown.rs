#![cfg(target_os = "linux")]
//! A VM launched through Cede keeps its disk until its Cede job is proven to have stopped.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, DisplaySpec, GuestOs,
    GuestWorkload, LaunchMode, NetworkSpec, QemuDesktopBackend, TerminateOutcome, VmBackend,
    VmError, VmExitStatus, VmHandle, VmRuntimeState, VmSpec, pid_matches_live_process,
    read_linux_pid_start_ticks, resolve_recorded_launch, terminate_verified_pid,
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
import json, os, select, signal, subprocess, sys, time
signal.alarm(60)  # do not outlive a failed test
here = os.path.dirname(os.path.abspath(sys.argv[0]))
at = lambda name: os.path.join(here, name)
def event(text):
    with open(at("events"), "a") as f:
        f.write(text + "\n")
def read_start_ticks(pid):
    with open(f"/proc/{pid}/stat") as f:
        return int(f.read().rsplit(") ", 1)[1].split()[19])
def open_verified_vmm_pidfd():
    """A pidfd for the recorded VMM, or None unless that very process is running."""
    try:
        with open(at("vmm.pid")) as f:
            pid, expected_ticks = map(int, f.read().split())
        if not 1 < pid < 2**31:
            return None
        fd = os.pidfd_open(pid, 0)
    except (OSError, ValueError):
        return None
    verified = False
    try:
        # Both checks come after the open, so they are about the process that the pidfd names.
        same = read_start_ticks(pid) == expected_ticks
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        verified = same and not poll.poll(0)
    except (OSError, ValueError, IndexError):
        pass
    finally:
        if not verified:
            os.close(fd)
    return fd if verified else None
def alive():
    fd = open_verified_vmm_pidfd()
    if fd is None:
        return False
    os.close(fd)
    return True
with open(at("config.json")) as f:
    config = json.load(f)
command, job = sys.argv[1], "889305f0-0e5f-45f9-9bd9-650ea37ee003"
if command == "run" and "--help" in sys.argv:
    event("help")
    print("Options:\n      --need-mib <NEED_MIB>  Estimate\n  -h, --help  Print help")
elif command == "run":
    event("run starts")
    def on_term(*_):
        event("run got SIGTERM")
        os._exit(143)
    signal.signal(signal.SIGTERM, on_term)
    noise = "noise " * 200 + "\n"
    sys.stderr.write(noise * config.get("noise", 0))
    if "fail_before_receipt" in config:
        sys.exit(config["fail_before_receipt"])
    while os.path.exists(at("hold-receipt")):
        time.sleep(0.01)
    if config.get("receipt", True):
        sys.stderr.write(f"cede: receipt {job}\n")
        sys.stderr.write("cede: receipt a-later-line\n")
    sys.stderr.write(noise * config.get("noise", 0))
    sys.stderr.flush()
    if "refuse" in config:
        sys.exit(config["refuse"])
    vmm = subprocess.Popen(sys.argv[sys.argv.index("--") + 1:], start_new_session=True)
    with open(at("vmm.pid.tmp"), "w") as f:
        f.write(f"{vmm.pid} {read_start_ticks(vmm.pid)}")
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
    if "cancel_delay" in config:
        time.sleep(config["cancel_delay"])
    fd = None if config.get("cancel_fails") else open_verified_vmm_pidfd()
    if fd is None:
        sys.exit(f"cede: Workload {job} already finished. Nothing cancelled.")
    try:
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    finally:
        os.close(fd)
elif command == "inspect":
    assert sys.argv[2:] == [job, "--json"], sys.argv
    if os.path.exists(at("inspect")):
        with open(at("inspect")) as f:
            print(f.read())
        sys.exit(config.get("inspect_exit", 0))
    running = alive()
    event("inspect says " + ("running" if running else "completed"))
    outcome = {"kind": "uncollected"} if running else {"kind": "signaled", "signal": 15}
    view = {"stale": False, "state": "running" if running else "completed"}
    print(json.dumps({"schema": 3, "outcome": outcome, "view": view}))
"#;

/// Stands in for Cloud Hypervisor, QEMU and swtpm. Exits when asked to on its control socket,
/// unless a file `hang` is beside it. On `SIGTERM` it takes 300 ms to exit, as if flushing its disk.
///
/// With a file `powerdown-secs`, `system_powerdown` takes that long, and the `cede run` client loses
/// the service as it starts.
const FAKE_DAEMON: &str = r#"#!/usr/bin/env python3
import os, re, signal, socket, sys, threading, time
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
def power_down():
    if not os.path.exists(os.path.join(here, "powerdown-secs")):
        return asked_to_exit()
    with open(os.path.join(here, "powerdown-secs")) as f:
        threading.Timer(float(f.read()), asked_to_exit).start()
    open(os.path.join(here, "lose-service"), "w").close()
path = re.search(r"/[^,= ]*/(ch-api|qmp|swtpm)\.sock", " ".join(sys.argv[1:])).group()
while name == "fake-vmm" and os.path.exists(os.path.join(here, "hold-vmm")):
    time.sleep(0.01)
if "qmp" in path and os.path.exists(os.path.join(here, "fail-create")):
    sys.exit(1)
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
                if b"system_powerdown" in command:
                    event("powerdown")
                    power_down()
                if b"quit" in command:
                    event("quit")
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
    if "vm.boot" in request and os.path.exists(os.path.join(here, "exit-after-boot")):
        os._exit(0)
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
            boot_timeout: None,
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

    /// The PID and start time of the VMM that the fake Cede started, if it got that far.
    fn recorded_vmm(&self) -> Option<(u32, u64)> {
        let raw = fs::read_to_string(self.path("vmm.pid")).ok()?;
        let (pid, start_ticks) = raw.trim().split_once(' ')?;
        Some((pid.parse().ok()?, start_ticks.parse().ok()?))
    }

    fn vmm_is_running(&self) -> TestResult<bool> {
        let (pid, start_ticks) = self.recorded_vmm().ok_or("no VMM was recorded")?;
        Ok(pid_matches_live_process(pid, Some(start_ticks)))
    }

    fn edit_marker(&self, change: impl FnOnce(&mut Value)) -> TestResult {
        let mut marker = self.marker()?;
        change(&mut marker);
        let path = self.spec.runtime_dir.join(".instance.json");
        Ok(fs::write(path, marker.to_string())?)
    }
}

impl Drop for FakeHost {
    /// Stops a VMM that a test left running on purpose.
    fn drop(&mut self) {
        let Some((pid, start_ticks)) = self.recorded_vmm() else {
            return;
        };
        // On its own thread, because this one may already be running a Tokio runtime.
        let stopper = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            runtime.map(|runtime| runtime.block_on(terminate_verified_pid(pid, Some(start_ticks))))
        });
        let _ = stopper.join();
    }
}

/// A process that is not a VMM. Killed and reaped even when an assertion fails.
struct Sleeper(Child);

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn backend(driver: Driver, dir: &Path, cede: &Path) -> Box<dyn VmBackend> {
    let vmm = dir.join("fake-vmm");
    match driver {
        Driver::CloudHypervisor => {
            Box::new(CloudHypervisorBackend::new(vmm).with_cede_binary(cede))
        }
        Driver::Qemu => Box::new(
            QemuDesktopBackend::new(vmm, dir.join("fake-qemu-img"), dir.join("fake-swtpm"))
                .with_cede_binary(cede)
                .with_shutdown_grace(Duration::from_secs(2)),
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

/// Waits until `done` returns `true`.
async fn wait_until(what: &str, mut done: impl FnMut() -> TestResult<bool>) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done()? {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

/// Checks that nothing of `handle` was stopped or asked to stop since `events` was read.
async fn assert_untouched(host: &FakeHost, handle: &VmHandle, events: &str) -> TestResult {
    // The fake daemons take 300 ms to exit after a `SIGTERM`.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let since = host.events()?.split_off(events.len());
    for sign in ["cancel", "SIGTERM", "powerdown", "quit", "shut down"] {
        assert!(!since.contains(sign), "{since}");
    }
    assert!(host.vmm_is_running()?);
    let client = handle.pid.ok_or("no pid")?;
    assert!(pid_matches_live_process(client, handle.pid_start_ticks));
    assert_eq!(handle.aux_pid.is_some(), host.driver == Driver::Qemu);
    if let Some(swtpm) = handle.aux_pid {
        assert!(pid_matches_live_process(swtpm, handle.aux_pid_start_ticks));
    }
    assert!(handle.primary_disk_path.exists());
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
        assert!(marker["boot_id"].is_string(), "{marker}");

        host.backend.destroy(&handle).await?;
        let events = host.events()?;
        assert!(events.contains("fake-vmm shut down"), "{events}");
        let powered_down = events.contains("fake-vmm powerdown");
        assert_eq!(powered_down, driver == Driver::Qemu, "{events}");
        assert!(!events.contains("fake-vmm quit"), "{events}");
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
        if driver == Driver::Qemu {
            let (powerdown, quit) = (position("fake-vmm powerdown")?, position("fake-vmm quit")?);
            assert!(powerdown < quit && quit < cancelled, "{events}");
        }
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
    let q = || json!({"kind": "queued"});
    let can = json!({"kind": "cancelled"});
    let ok = |n, r| (n, true, r, json!({}), None);
    let err = |n, r| (n, false, r, json!({}), None);
    vec![
        ok("exited", done.clone()),
        ok("signaled", rep(no(), "completed", sig)),
        err("running", rep(no(), "running", unc())),
        err("queued", rep(no(), "queued", q())),
        err("starting", rep(no(), "starting", unc())),
        err("completed, but queued", rep(no(), "completed", q())),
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
        let outcome = terminate_verified_pid(client_pid, handle.pid_start_ticks).await;
        assert_eq!(outcome, TerminateOutcome::Terminated);
        assert!(host.events()?.contains("run got SIGTERM"));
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
async fn failed_boot_whose_cleanup_crosses_boot_timeout_keeps_control_error() -> TestResult {
    let mut host = FakeHost::new(Driver::CloudHypervisor, json!({"cancel_delay": 1.2}))?;
    fs::write(host.path("fail-create"), b"")?;
    host.spec.boot_timeout = Some(Duration::from_secs(1));
    let mut handle = host.backend.prepare(&host.spec).await?;
    let started = Instant::now();
    let err = host
        .backend
        .boot(&mut handle, &host.spec)
        .await
        .err()
        .ok_or("booted")?;
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "expected cleanup to cross boot_timeout, elapsed {:?}",
        started.elapsed()
    );
    assert!(
        matches!(err, VmError::ControlProtocol(ref msg) if msg.contains("500")),
        "unexpected error: {err:?}"
    );
    assert_eq!((handle.pid, &handle.cede_job_id), (None, &None));
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn receipt_timeout_whose_stderr_drain_crosses_boot_timeout_keeps_control_error() -> TestResult
{
    let mut host = FakeHost::new(Driver::CloudHypervisor, json!({"receipt": false}))?;
    fs::write(host.path("hold-receipt"), b"")?;
    host.spec.boot_timeout = Some(Duration::from_millis(10_500));
    let mut handle = host.backend.prepare(&host.spec).await?;
    let started = Instant::now();
    let err = host
        .backend
        .boot(&mut handle, &host.spec)
        .await
        .err()
        .ok_or("booted")?;
    assert!(
        started.elapsed() >= Duration::from_millis(10_500),
        "expected stderr drain and cleanup to cross boot_timeout, elapsed {:?}",
        started.elapsed()
    );
    assert!(
        matches!(err, VmError::ControlProtocol(ref msg) if msg.contains("cede run printed no receipt ID")),
        "unexpected error: {err:?}"
    );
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
        // Deferred, failed to launch, and a usage error before it had an ID.
        for (config, report) in [
            (json!({"refuse": 75}), None),
            (json!({"refuse": 1}), Some(refused("launch_failed"))),
            (json!({"fail_before_receipt": 2, "noise": 1}), None),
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
async fn client_that_failed_without_a_job_id_proves_nothing() -> TestResult {
    for driver in DRIVERS {
        for code in [1, 143] {
            let host = FakeHost::new(driver, json!({"fail_before_receipt": code}))?;
            let (handle, error) = host.fail_boot().await?;
            assert!(error.contains("cleanup failed"), "{code}: {error}");
            assert!(error.contains("may still be running"), "{code}: {error}");
            assert_eq!(handle.launch_mode, LaunchMode::Cede);
            assert!(handle.pid.is_some());
            let marker = host.marker()?;
            assert_eq!(marker["cede_job_pending"], true, "{marker}");
            assert_eq!(marker["launch_mode"], "cede", "{marker}");

            let restarted = host.restarted();
            for backend in [&host.backend, &restarted] {
                assert!(backend.inspect(&handle).await.is_err(), "{code}");
                assert!(backend.destroy(&handle).await.is_err(), "{code}");
                assert!(backend.prepare(&host.spec).await.is_err(), "{code}");
            }
            assert!(handle.primary_disk_path.exists());
            assert_eq!(host.marker()?["cede_job_pending"], true);
        }
    }
    Ok(())
}

#[tokio::test]
async fn nothing_is_started_before_its_launch_is_reserved() -> TestResult {
    use AdmissionWrapper::Direct;
    for (driver, admission, has_tpm) in [
        (Driver::CloudHypervisor, CEDE, false),
        (Driver::CloudHypervisor, Direct, false),
        (Driver::Qemu, CEDE, false),
        (Driver::Qemu, Direct, false),
        (Driver::Qemu, Direct, true),
    ] {
        let mut host = FakeHost::new(driver, json!({}))?;
        host.spec.admission = admission;
        if let BootSpec::QemuUefi { base_tpm_dir, .. } = &mut host.spec.boot
            && !has_tpm
        {
            *base_tpm_dir = None;
        }
        let mut handle = host.backend.prepare(&host.spec).await?;
        let (prepared, unbooted) = (host.marker()?, handle.clone());
        // A stale socket is removed just before the process that listens on it is started.
        let first_socket = if has_tpm {
            handle.runtime_dir.join("swtpm.sock")
        } else {
            handle.control_socket_path.clone()
        };
        fs::write(&first_socket, b"")?;
        // A directory in place of the temporary file makes the write fail.
        let blocker = handle.runtime_dir.join(".instance.json.tmp");
        fs::create_dir(&blocker)?;
        let error = host.backend.boot(&mut handle, &host.spec).await;
        assert!(
            matches!(error, Err(VmError::Io { ref op, .. }) if op == "write .instance.json"),
            "{error:?}"
        );
        assert_eq!(host.events()?, "");
        assert!(first_socket.exists(), "{driver:?} {admission:?}");
        assert_eq!((&handle, host.marker()?), (&unbooted, prepared));

        fs::remove_dir(&blocker)?;
        host.backend.boot(&mut handle, &host.spec).await?;
        let expected = match admission {
            Direct => LaunchMode::Direct,
            AdmissionWrapper::Cede { .. } => LaunchMode::Cede,
        };
        assert_eq!(handle.launch_mode, expected);
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn failed_direct_spawn_gives_up_the_reservation() -> TestResult {
    for driver in DRIVERS {
        for missing in ["fake-vmm", "fake-swtpm"] {
            if (driver, missing) == (Driver::CloudHypervisor, "fake-swtpm") {
                continue;
            }
            let mut host = FakeHost::new(driver, json!({}))?;
            host.spec.admission = AdmissionWrapper::Direct;
            let mut handle = host.backend.prepare(&host.spec).await?;
            let (prepared, unbooted) = (host.marker()?, handle.clone());
            fs::rename(host.path(missing), host.path("away"))?;
            assert!(host.backend.boot(&mut handle, &host.spec).await.is_err());
            assert_eq!((&handle, host.marker()?), (&unbooted, prepared));

            fs::rename(host.path("away"), host.path(missing))?;
            host.backend.boot(&mut handle, &host.spec).await?;
            host.backend.destroy(&handle).await?;
            assert!(!handle.primary_disk_path.exists());
        }
    }
    Ok(())
}

/// Boots a VM as a daemon does, lets it exit, fails to boot it again and then succeeds. What the daemon
/// had recorded before the first boot must not name the VMM of the last one.
async fn reboot_after_failure(
    driver: Driver,
    admission: AdmissionWrapper,
    has_tpm: bool,
    failure: &str,
) -> TestResult {
    let (host, mut handle, recorded) = boot_and_crash_with(driver, admission, has_tpm).await?;
    let vmm = match admission {
        AdmissionWrapper::Direct => handle.pid.zip(handle.pid_start_ticks),
        AdmissionWrapper::Cede { .. } => host.recorded_vmm(),
    };
    let (vmm, ticks) = vmm.ok_or("no VMM was recorded")?;
    let _ = terminate_verified_pid(vmm, Some(ticks)).await;
    host.backend.wait(&handle).await?;
    // The first backend has not reaped swtpm, so only another one can boot the VM again.
    let other = host.restarted();
    let backend = if let Some(swtpm) = handle.aux_pid {
        let _ = terminate_verified_pid(swtpm, handle.aux_pid_start_ticks).await;
        &other
    } else {
        &host.backend
    };

    let socket = handle.control_socket_path.clone();
    let blocker = handle.runtime_dir.join(".instance.json.tmp");
    match failure {
        "marker" => fs::create_dir(&blocker)?,
        "socket" => {
            fs::remove_file(&socket)?;
            fs::create_dir(&socket)?;
        }
        _ => fs::rename(host.path("fake-vmm"), host.path("away"))?,
    }
    let error = backend.boot(&mut handle, &host.spec).await;
    let expected = match &error {
        Err(VmError::Io { op, .. }) if failure == "marker" => op == "write .instance.json",
        Err(VmError::Io { op, .. }) => op == "remove stale control socket",
        Err(VmError::MissingCapability(_)) => failure == "missing VMM",
        _ => false,
    };
    assert!(expected, "{failure}: {error:?}");
    assert_eq!((&handle.boot_id, handle.pid), (&None, None));
    assert_eq!(handle.launch_mode, LaunchMode::Unknown);
    if failure != "marker" {
        assert!(host.marker()?.get("boot_id").is_none());
    }
    match failure {
        "marker" => fs::remove_dir(&blocker)?,
        "socket" => fs::remove_dir(&socket)?,
        _ => fs::rename(host.path("away"), host.path("fake-vmm"))?,
    }

    backend.boot(&mut handle, &host.spec).await?;
    assert!(handle.boot_id.is_some());
    assert_ne!(handle.boot_id, recorded.boot_id);
    assert_eq!(
        host.marker()?["boot_id"].as_str(),
        handle.boot_id.as_deref()
    );
    for backend in [backend, &host.restarted()] {
        assert!(backend.destroy(&recorded).await.is_err());
    }
    // The fake daemons take 300 ms to exit after a `SIGTERM`.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(is_running(&handle) && handle.primary_disk_path.exists());
    backend.destroy(&handle).await?;
    assert!(!is_running(&handle) && !handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn retry_after_a_failed_reboot_is_not_taken_for_the_first_boot() -> TestResult {
    use AdmissionWrapper::Direct;
    for (driver, has_tpm) in [
        (Driver::CloudHypervisor, false),
        (Driver::Qemu, false),
        (Driver::Qemu, true),
    ] {
        for (admission, failure) in [
            (Direct, "marker"),
            (Direct, "socket"),
            (Direct, "missing VMM"),
            (CEDE, "marker"),
            (CEDE, "socket"),
        ] {
            reboot_after_failure(driver, admission, has_tpm, failure)
                .await
                .map_err(|err| format!("{driver:?} {admission:?} {has_tpm} {failure}: {err}"))?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn reboot_without_a_tpm_does_not_forget_an_unreaped_swtpm() -> TestResult {
    let (host, mut handle, _) = boot_and_crash(Driver::Qemu, AdmissionWrapper::Direct).await?;
    for (pid, ticks) in [
        (handle.pid, handle.pid_start_ticks),
        (handle.aux_pid, handle.aux_pid_start_ticks),
    ] {
        let _ = terminate_verified_pid(pid.ok_or("no pid")?, ticks).await;
    }
    host.backend.wait(&handle).await?;
    fs::remove_dir_all(handle.runtime_dir.join("tpm"))?;
    let (before, marker) = (handle.clone(), host.marker()?);
    let error = host.backend.boot(&mut handle, &host.spec).await;
    assert!(
        format!("{error:?}").contains("is already booted"),
        "{error:?}"
    );
    assert_eq!((&handle, host.marker()?), (&before, marker));
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

/// Boots a VM as a daemon does, and returns its handle with what that daemon had recorded before the
/// boot. It is all that is left if the daemon dies before it can record the outcome.
async fn boot_and_crash(
    driver: Driver,
    admission: AdmissionWrapper,
) -> TestResult<(FakeHost, VmHandle, VmHandle)> {
    boot_and_crash_with(driver, admission, driver == Driver::Qemu).await
}

async fn boot_and_crash_with(
    driver: Driver,
    admission: AdmissionWrapper,
    has_tpm: bool,
) -> TestResult<(FakeHost, VmHandle, VmHandle)> {
    let mut host = FakeHost::new(driver, json!({}))?;
    host.spec.admission = admission;
    if let BootSpec::QemuUefi { base_tpm_dir, .. } = &mut host.spec.boot
        && !has_tpm
    {
        *base_tpm_dir = None;
    }
    let mut booted = host.backend.prepare(&host.spec).await?;
    booted.boot_id = Some("boot-1".to_owned());
    let mut recorded = booted.clone();
    recorded.launch_mode = match admission {
        AdmissionWrapper::Direct => LaunchMode::Direct,
        AdmissionWrapper::Cede { .. } => LaunchMode::Cede,
    };
    host.backend.boot(&mut booted, &host.spec).await?;
    assert_eq!(booted.boot_id, recorded.boot_id);
    assert_eq!(host.marker()?["boot_id"], "boot-1");
    Ok((host, booted, recorded))
}

/// Whether every process of `booted` is running. Under Cede, its PID is that of the client.
fn is_running(booted: &VmHandle) -> bool {
    let vmm = (booted.pid, booted.pid_start_ticks);
    let aux = (booted.aux_pid, booted.aux_pid_start_ticks);
    let runs = |(pid, ticks): (Option<u32>, _)| pid.map(|pid| pid_matches_live_process(pid, ticks));
    runs(vmm) == Some(true) && runs(aux) != Some(false)
}

#[tokio::test]
async fn boot_that_the_daemon_did_not_survive_is_recovered_from_its_marker() -> TestResult {
    for driver in DRIVERS {
        for admission in [CEDE, AdmissionWrapper::Direct] {
            let (host, booted, recorded) = boot_and_crash(driver, admission).await?;
            let restarted = host.restarted();
            assert_eq!(restarted.inspect(&recorded).await?, VmRuntimeState::Running);
            restarted.destroy(&recorded).await?;
            for (pid, ticks) in [
                (booted.pid, booted.pid_start_ticks),
                (booted.aux_pid, booted.aux_pid_start_ticks),
            ] {
                assert!(!pid.is_some_and(|pid| pid_matches_live_process(pid, ticks)));
            }
            if admission == CEDE {
                assert!(host.events()?.contains(&format!("cancel {JOB}")));
                assert!(!host.vmm_is_running()?);
            }
            assert_swtpm_stopped(&host, &booted)?;
            assert!(!booted.primary_disk_path.exists());
            assert!(host.marker().is_err());
        }
    }
    Ok(())
}

/// The daemon died between starting a process and recording it.
#[tokio::test]
async fn process_that_was_started_but_not_recorded_is_never_guessed() -> TestResult {
    let vmm = ["pid", "pid_start_ticks", "cede_job_id"];
    let aux = ["aux_pid", "aux_pid_start_ticks"];
    for (driver, admission, pending, forgotten) in [
        (Driver::CloudHypervisor, CEDE, "cede_job_pending", &vmm[..]),
        (Driver::Qemu, CEDE, "cede_job_pending", &vmm[..]),
        // The client is recorded before its job.
        (Driver::Qemu, CEDE, "cede_job_pending", &vmm[2..]),
        (
            Driver::CloudHypervisor,
            AdmissionWrapper::Direct,
            "spawn_pending",
            &vmm[..],
        ),
        (
            Driver::Qemu,
            AdmissionWrapper::Direct,
            "spawn_pending",
            &vmm[..],
        ),
        // The reservation of swtpm, which comes before any launch mode.
        (
            Driver::Qemu,
            AdmissionWrapper::Direct,
            "spawn_pending",
            &aux[..],
        ),
    ] {
        let (host, booted, recorded) = boot_and_crash(driver, admission).await?;
        let complete = host.marker()?;
        host.edit_marker(|marker| {
            for field in forgotten {
                marker[field].take();
            }
            marker[pending] = json!(true);
            if forgotten == aux {
                for field in vmm {
                    marker[field].take();
                }
                marker["launch_mode"] = json!("unknown");
            }
        })?;
        let events = host.events()?;
        let restarted = host.restarted();
        assert!(restarted.inspect(&recorded).await.is_err());
        let error = restarted.destroy(&recorded).await;
        assert!(
            format!("{error:?}").contains("may still be running"),
            "{driver:?} {forgotten:?}: {error:?}"
        );
        assert!(restarted.prepare(&host.spec).await.is_err());
        // The fake daemons take 300 ms to exit after a `SIGTERM`.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(host.events()?.replace("inspect says running\n", ""), events);
        assert!(is_running(&booted) && booted.primary_disk_path.exists());

        host.edit_marker(|marker| *marker = complete)?;
        restarted.destroy(&recorded).await?;
        assert!(!is_running(&booted) && !booted.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn marker_of_another_boot_or_launch_mode_recovers_nothing() -> TestResult {
    for driver in DRIVERS {
        for admission in [CEDE, AdmissionWrapper::Direct] {
            let (host, booted, recorded) = boot_and_crash(driver, admission).await?;
            let events = host.events()?;
            let other_mode = match recorded.launch_mode {
                LaunchMode::Cede => LaunchMode::Direct,
                _ => LaunchMode::Cede,
            };
            let with = |boot_id: Option<&str>, launch_mode| VmHandle {
                boot_id: boot_id.map(str::to_owned),
                launch_mode,
                ..recorded.clone()
            };
            for stale in [
                // Prepared, but not about to be booted.
                with(None, LaunchMode::Unknown),
                with(None, recorded.launch_mode),
                with(Some("boot-0"), recorded.launch_mode),
                with(Some("boot-1"), other_mode),
            ] {
                let restarted = host.restarted();
                assert!(restarted.destroy(&stale).await.is_err(), "{stale:?}");
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert_eq!(host.events()?, events);
            assert!(is_running(&booted) && booted.primary_disk_path.exists());
            host.backend.destroy(&booted).await?;
            assert!(!booted.primary_disk_path.exists());
        }
    }
    Ok(())
}

#[tokio::test]
async fn failed_spawn_of_cede_gives_up_the_reservation() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let without_cede = backend(driver, host.dir.path(), &host.path("missing-cede"));
        let mut handle = without_cede.prepare(&host.spec).await?;
        let (prepared, unbooted) = (host.marker()?, handle.clone());
        let error = without_cede.boot(&mut handle, &host.spec).await;
        assert!(
            matches!(error, Err(VmError::MissingCapability(_))),
            "{error:?}"
        );
        assert_eq!((&handle, host.marker()?), (&unbooted, prepared));

        // This also needs swtpm to have been reaped.
        host.backend.boot(&mut handle, &host.spec).await?;
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

/// The daemon recorded that Cede was to launch the VM, and then not that this failed. The marker shows
/// that nothing runs, but only to a handle that names nothing itself.
#[tokio::test]
async fn failed_cede_boot_that_was_only_planned_is_recovered_from_a_clean_marker() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let without_cede = backend(driver, host.dir.path(), &host.path("missing-cede"));
        let mut handle = without_cede.prepare(&host.spec).await?;
        handle.boot_id = Some("boot-1".to_owned());
        let planned = VmHandle {
            launch_mode: LaunchMode::Cede,
            ..handle.clone()
        };
        assert!(without_cede.boot(&mut handle, &host.spec).await.is_err());
        let clean = host.marker()?;
        assert!(clean.get("boot_id").is_none(), "{clean}");

        let other = Sleeper(Command::new("sleep").arg("60").spawn()?);
        let pid = other.0.id();
        let start_ticks = read_linux_pid_start_ticks(pid);
        let without_boot = VmHandle {
            boot_id: None,
            ..planned.clone()
        };
        let with_pid = VmHandle {
            pid: Some(pid),
            pid_start_ticks: start_ticks,
            ..planned.clone()
        };
        let with_helper = VmHandle {
            aux_pid: Some(pid),
            aux_pid_start_ticks: start_ticks,
            ..planned.clone()
        };
        let restarted = host.restarted();
        for unproven in [&without_boot, &with_pid, &with_helper] {
            assert!(resolve_recorded_launch(unproven).await.is_err());
            assert!(restarted.destroy(unproven).await.is_err());
        }
        for (field, value) in [
            ("instance_id", json!("another")),
            ("instance_id", Value::Null),
            ("boot_id", json!("boot-0")),
            ("spawn_pending", json!(true)),
            ("cede_job_pending", json!(true)),
        ] {
            host.edit_marker(|marker| marker[field] = value)?;
            assert!(resolve_recorded_launch(&planned).await.is_err(), "{field}");
            assert!(restarted.destroy(&planned).await.is_err(), "{field}");
            host.edit_marker(|marker| *marker = clean.clone())?;
        }
        let marker = planned.runtime_dir.join(".instance.json");
        fs::rename(&marker, host.path("away"))?;
        assert!(resolve_recorded_launch(&planned).await.is_err());
        assert!(restarted.destroy(&planned).await.is_err());
        fs::rename(host.path("away"), &marker)?;
        assert!(pid_matches_live_process(pid, start_ticks));
        assert!(planned.primary_disk_path.exists());

        let known = resolve_recorded_launch(&planned).await?;
        assert_eq!(known.launch_mode, LaunchMode::Unknown);
        assert_eq!((known.pid, &known.cede_job_id), (None, &None));
        restarted.destroy(&planned).await?;
        assert!(!planned.primary_disk_path.exists() && !marker.exists());
        // What the daemon saved before that is enough to finish without the marker.
        restarted.destroy(&known).await?;
    }
    Ok(())
}

/// What is left if the daemon dies, or cannot write the marker again, just after starting Cede.
#[tokio::test]
async fn reservation_without_a_pid_keeps_the_disk() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let mut handle = host.backend.prepare(&host.spec).await?;
        host.edit_marker(|marker| {
            marker["launch_mode"] = json!("cede");
            marker["cede_job_pending"] = json!(true);
        })?;
        assert!(host.backend.inspect(&handle).await.is_err());
        assert!(host.backend.destroy(&handle).await.is_err());
        assert!(host.backend.prepare(&host.spec).await.is_err());
        assert!(host.backend.boot(&mut handle, &host.spec).await.is_err());
        assert!(handle.primary_disk_path.exists());
        assert_eq!(host.events()?, "");
    }
    Ok(())
}

/// Before launch modes were recorded, `pid` could be a `cede run` client, and nothing said so.
#[tokio::test]
async fn pid_recorded_without_a_launch_mode_is_never_signalled() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let prepared = host.backend.prepare(&host.spec).await?;
        let mut client = Sleeper(Command::new("sleep").arg("60").spawn()?);
        let pid = client.0.id();
        let ticks = read_linux_pid_start_ticks(pid).ok_or("no start time")?;
        let mut old = serde_json::to_value(&prepared)?;
        let fields = old.as_object_mut().ok_or("not an object")?;
        fields.remove("launch_mode");
        fields.remove("cede_job_id");
        fields.insert("pid".to_owned(), json!(pid));
        fields.insert("pid_start_ticks".to_owned(), json!(ticks));
        let handle: VmHandle = serde_json::from_value(old)?;
        assert_eq!(handle.launch_mode, LaunchMode::Unknown);
        let marker_path = host.spec.runtime_dir.join(".instance.json");
        let old_marker = json!({
            "instance_id": handle.instance_id, "pid": pid, "pid_start_ticks": ticks,
            "aux_pid": null, "aux_pid_start_ticks": null,
        });
        fs::write(&marker_path, old_marker.to_string())?;

        assert!(host.backend.prepare(&host.spec).await.is_err());
        for backend in [&host.backend, &host.restarted()] {
            assert!(backend.inspect(&handle).await.is_err());
            let error = backend.destroy(&handle).await.err().ok_or("destroyed")?;
            assert!(error.to_string().contains("older version"), "{error}");
        }
        // Either record is enough to refuse.
        for unresolvable in [&handle, &prepared] {
            let error = resolve_recorded_launch(unresolvable)
                .await
                .err()
                .ok_or("resolved pre-P3c record while PID was alive")?;
            assert!(error.to_string().contains("older version"), "{error}");
            assert!(error.to_string().contains("cede status"), "{error}");
        }
        assert!(host.backend.destroy(&prepared).await.is_err());
        fs::remove_file(&marker_path)?;
        assert!(host.backend.inspect(&handle).await.is_err());
        assert!(host.backend.destroy(&handle).await.is_err());
        // A signal sent above would end `sleep` well within this time.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(client.0.try_wait()?.is_none());

        // The end of a client does not prove that its job has ended.
        fs::write(&marker_path, old_marker.to_string())?;
        drop(client);
        for unresolvable in [&handle, &prepared] {
            let error = resolve_recorded_launch(unresolvable)
                .await
                .err()
                .ok_or("resolved pre-P3c record after PID exited")?;
            assert!(error.to_string().contains("older version"), "{error}");
            assert!(error.to_string().contains("cede status"), "{error}");
        }
        assert!(host.backend.inspect(&handle).await.is_err());
        assert!(host.backend.destroy(&handle).await.is_err());
        assert!(host.backend.prepare(&host.spec).await.is_err());
        assert!(handle.primary_disk_path.exists());
        assert_eq!(host.events()?, "");
    }
    Ok(())
}

#[tokio::test]
async fn handle_and_marker_that_disagree_stop_nothing() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let handle = host.boot().await?;
        let (recorded, events) = (host.marker()?, host.events()?);
        let restarted = host.restarted();
        let both = vec![&host.backend, &restarted];
        let reservation = |boot_id: Value| {
            json!({
                "boot_id": boot_id, "cede_job_pending": true, "cede_job_id": null,
                "pid": null, "pid_start_ticks": null,
            })
        };
        for (change, backends) in [
            (
                json!({"cede_job_id": "11111111-0e5f-45f9-9bd9-650ea37ee003"}),
                both.clone(),
            ),
            (
                json!({"cede_job_id": null, "launch_mode": "direct"}),
                both.clone(),
            ),
            (
                json!({"cede_job_id": null, "launch_mode": "unknown"}),
                both.clone(),
            ),
            (reservation(json!("later-boot")), both.clone()),
            (reservation(json!(null)), both),
            // Only the process that booted the VM knows its boot ID.
            (json!({"boot_id": "later-boot"}), vec![&host.backend]),
        ] {
            host.edit_marker(|marker| {
                for (key, value) in change.as_object().into_iter().flatten() {
                    marker[key] = value.clone();
                }
            })?;
            let changed = host.marker()?;
            for backend in backends {
                assert!(backend.inspect(&handle).await.is_err(), "{change}");
                assert!(backend.destroy(&handle).await.is_err(), "{change}");
            }
            assert_eq!(host.marker()?, changed);
            host.edit_marker(|marker| marker.clone_from(&recorded))?;
        }
        assert_untouched(&host, &handle, &events).await?;
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn handle_that_contradicts_its_launch_stops_nothing() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let handle = host.boot().await?;
        let (recorded, events) = (host.marker()?, host.events()?);
        let restarted = host.restarted();
        let without_job = |launch_mode| VmHandle {
            launch_mode,
            cede_job_id: None,
            ..handle.clone()
        };
        let legacy = without_job(LaunchMode::Unknown);
        let direct = without_job(LaunchMode::Direct);
        let other_job = VmHandle {
            cede_job_id: Some("11111111-0e5f-45f9-9bd9-650ea37ee003".to_owned()),
            ..handle.clone()
        };
        let other_vm = VmHandle {
            instance_id: Some("older-vm".to_owned()),
            ..handle.clone()
        };
        for wrong in [&legacy, &direct, &other_job] {
            assert!(restarted.inspect(wrong).await.is_err(), "{wrong:?}");
            assert!(restarted.destroy(wrong).await.is_err(), "{wrong:?}");
        }
        // The process that started the client knows better than the handle, whatever the marker says.
        let replaced = json!({
            "instance_id": "newer-vm", "pid": null, "pid_start_ticks": null,
            "aux_pid": null, "aux_pid_start_ticks": null,
        });
        let marker_path = host.spec.runtime_dir.join(".instance.json");
        for marker in [Some(&recorded), Some(&replaced), None] {
            match marker {
                Some(marker) => fs::write(&marker_path, marker.to_string())?,
                None => fs::remove_file(&marker_path)?,
            }
            for wrong in [&legacy, &direct, &other_job, &other_vm] {
                let case = format!("{marker:?} {wrong:?}");
                assert!(host.backend.inspect(wrong).await.is_err(), "{case}");
                assert!(host.backend.destroy(wrong).await.is_err(), "{case}");
            }
        }
        assert_untouched(&host, &handle, &events).await?;

        fs::write(&marker_path, recorded.to_string())?;
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn stale_prepared_handle_does_not_cancel_a_later_cede_boot() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let prepared = host.backend.prepare(&host.spec).await?;
        let mut booted = prepared.clone();
        host.backend.boot(&mut booted, &host.spec).await?;
        let events = host.events()?;
        for backend in [&host.backend, &host.restarted()] {
            let error = backend.destroy(&prepared).await.err().ok_or("destroyed")?;
            assert!(
                error.to_string().contains("may still be running"),
                "{error}"
            );
            assert!(backend.inspect(&prepared).await.is_err());
        }
        assert_untouched(&host, &booted, &events).await?;
        host.backend.destroy(&booted).await?;
        assert!(!booted.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &booted)?;
    }
    Ok(())
}

#[tokio::test]
async fn direct_handle_with_a_cede_job_id_stops_nothing() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let handle = host.boot().await?;
        let events = host.events()?;
        let bad = VmHandle {
            launch_mode: LaunchMode::Direct,
            ..handle.clone()
        };
        for backend in [&host.backend, &host.restarted()] {
            let error = backend.destroy(&bad).await.err().ok_or("destroyed")?;
            assert!(error.to_string().contains("direct launch"), "{error}");
            assert!(backend.inspect(&bad).await.is_err());
        }
        assert_untouched(&host, &handle, &events).await?;
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn restarted_qemu_keeps_swtpm_when_cede_cannot_stop_the_vmm() -> TestResult {
    let host = FakeHost::new(Driver::Qemu, json!({}))?;
    let handle = host.boot().await?;
    let events = host.events()?;
    let without_cede = backend(Driver::Qemu, host.dir.path(), &host.path("missing-cede"));
    let error = without_cede
        .destroy(&handle)
        .await
        .err()
        .ok_or("destroyed")?;
    assert!(
        error.to_string().contains("may still be running"),
        "{error}"
    );
    assert_untouched(&host, &handle, &events).await?;
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    assert_swtpm_stopped(&host, &handle)?;
    Ok(())
}

/// Two backends boot copies of one handle, so both boots have the same instance ID.
#[tokio::test]
async fn ended_boot_cannot_delete_the_disk_reserved_by_a_later_boot() -> TestResult {
    for driver in DRIVERS {
        // The first job ends and its client exits, but the first backend has not noticed.
        let host = FakeHost::new(driver, json!({}))?;
        let first = host.boot().await?;
        let (vmm, vmm_ticks) = host.recorded_vmm().ok_or("no VMM was recorded")?;
        let _ = terminate_verified_pid(vmm, Some(vmm_ticks)).await;
        if let Some(swtpm) = first.aux_pid {
            let _ = terminate_verified_pid(swtpm, first.aux_pid_start_ticks).await;
        }
        let client = first.pid.ok_or("no pid")?;
        wait_until("the first client never exited", || {
            Ok(!pid_matches_live_process(client, first.pid_start_ticks))
        })
        .await?;
        let first_boot = host.marker()?["boot_id"].clone();

        let second_backend = host.restarted();
        let mut second = first.clone();
        second_backend.boot(&mut second, &host.spec).await?;
        assert_eq!(second.instance_id, first.instance_id);
        let recorded = host.marker()?;
        assert!(recorded["boot_id"].is_string());
        assert_ne!(recorded["boot_id"], first_boot);

        // The marker as the second boot had it before it recorded its client.
        host.edit_marker(|marker| {
            for field in ["pid", "pid_start_ticks", "cede_job_id"] {
                marker[field].take();
            }
            marker["cede_job_pending"] = json!(true);
        })?;
        let (reserved, events) = (host.marker()?, host.events()?);
        assert!(host.backend.inspect(&first).await.is_err());
        let error = host.backend.destroy(&first).await;
        assert!(
            format!("{error:?}").contains("was booted again"),
            "{error:?}"
        );
        assert_eq!(host.marker()?, reserved);
        assert_untouched(&host, &second, &events).await?;

        host.edit_marker(|marker| marker.clone_from(&recorded))?;
        second_backend.destroy(&second).await?;
        assert!(!second.primary_disk_path.exists());
        // Nothing is left for the first handle to conflict with.
        host.backend.destroy(&first).await?;
    }
    Ok(())
}

#[tokio::test]
async fn failed_boot_keeps_the_reservation_of_a_later_boot() -> TestResult {
    for driver in DRIVERS {
        // The marker changes before the job ID is recorded, or after it.
        for hold in ["hold-receipt", "hold-vmm"] {
            let host = FakeHost::new(driver, json!({}))?;
            fs::write(host.path("fail-create"), b"")?;
            fs::write(host.path(hold), b"")?;
            let mut handle = host.backend.prepare(&host.spec).await?;
            let expected_job = if hold == "hold-vmm" {
                json!(JOB)
            } else {
                json!(null)
            };
            let mut reserved = Value::Null;
            let interfere = async {
                wait_until("the client was never recorded", || {
                    let marker = host.marker()?;
                    Ok(marker["pid"].is_u64() && marker["cede_job_id"] == expected_job)
                })
                .await?;
                host.edit_marker(|marker| {
                    for field in ["pid", "pid_start_ticks", "cede_job_id"] {
                        marker[field].take();
                    }
                    marker["cede_job_pending"] = json!(true);
                    marker["boot_id"] = json!("later-boot");
                })?;
                reserved = host.marker()?;
                TestResult::Ok(fs::remove_file(host.path(hold))?)
            };
            let (booted, interfered) =
                tokio::join!(host.backend.boot(&mut handle, &host.spec), interfere);
            interfered?;
            let error = booted.err().ok_or("booted")?.to_string();
            assert!(!error.contains("cleanup failed"), "{error}");
            let was_changed = error.contains("was changed while");
            assert_eq!(was_changed, hold == "hold-receipt", "{error}");
            assert_eq!((handle.pid, &handle.cede_job_id), (None, &None));
            assert_eq!(host.marker()?, reserved, "{driver:?} {hold}");
            assert!(host.backend.destroy(&handle).await.is_err());
            assert!(handle.primary_disk_path.exists());
        }
    }
    Ok(())
}

#[tokio::test]
async fn guest_keeps_its_shutdown_grace_when_the_cede_client_is_lost() -> TestResult {
    // The backend lets the guest power down for 2 seconds.
    for (powerdown_secs, in_time) in [("1", true), ("30", false)] {
        let host = FakeHost::new(Driver::Qemu, json!({"lose_service": true}))?;
        fs::write(host.path("powerdown-secs"), powerdown_secs)?;
        let handle = host.boot().await?;
        let started = Instant::now();
        host.backend.destroy(&handle).await?;
        let elapsed = started.elapsed();

        let events = host.events()?;
        let position = |text: &str| events.find(text).ok_or(format!("no {text:?} in {events}"));
        let lost = position("run lost the service")?;
        let shut_down = position("fake-vmm shut down")?;
        assert!(position("fake-vmm powerdown")? < lost && lost < shut_down);
        assert_eq!(!events.contains("fake-vmm quit"), in_time, "{events}");
        if !in_time {
            assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}: {events}");
        }
        assert!(!handle.primary_disk_path.exists());
        assert_swtpm_stopped(&host, &handle)?;
    }
    Ok(())
}

#[tokio::test]
async fn reused_pid_does_not_give_a_stale_handle_the_job_of_a_newer_vm() -> TestResult {
    for driver in DRIVERS {
        let host = FakeHost::new(driver, json!({}))?;
        let new = host.boot().await?;
        let restarted = host.restarted();
        // The second marker is from a version without instance IDs, and has no start time either.
        for anonymous in [false, true] {
            if anonymous {
                host.edit_marker(|marker| {
                    marker["instance_id"].take();
                    marker["pid_start_ticks"].take();
                })?;
            }
            for launch_mode in [LaunchMode::Unknown, LaunchMode::Direct, LaunchMode::Cede] {
                for instance_id in [None, Some("older-vm".to_owned())] {
                    let stale = VmHandle {
                        instance_id,
                        launch_mode,
                        pid_start_ticks: None,
                        aux_pid: None,
                        aux_pid_start_ticks: None,
                        cede_job_id: None,
                        ..new.clone()
                    };
                    for backend in [&host.backend, &restarted] {
                        assert!(backend.destroy(&stale).await.is_err(), "{stale:?}");
                    }
                }
            }
        }
        assert!(host.vmm_is_running()?);
        assert!(new.primary_disk_path.exists());
        let events = host.events()?;
        assert!(!events.contains("cancel"), "{events}");
        assert!(!events.contains("run got SIGTERM"), "{events}");
    }
    Ok(())
}

#[tokio::test]
async fn inspect_needs_the_client_to_exit_before_it_trusts_a_job_that_never_started() -> TestResult
{
    let cancelled =
        json!({"outcome": {"kind": "cancelled"}, "view": {"stale": false, "state": "cancelled"}});
    let host = FakeHost::new(Driver::CloudHypervisor, json!({}))?;
    let handle = host.boot().await?;
    fs::write(host.path("inspect"), cancelled.to_string())?;
    let restarted = host.restarted();
    let without_client = VmHandle {
        pid: None,
        pid_start_ticks: None,
        ..handle.clone()
    };
    assert!(restarted.inspect(&without_client).await.is_err());
    let client = handle.pid.ok_or("no pid")?;
    let _ = terminate_verified_pid(client, handle.pid_start_ticks).await;
    assert_eq!(restarted.inspect(&handle).await?, VmRuntimeState::Stopped);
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
        assert_eq!(handle.launch_mode, LaunchMode::Direct);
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
    assert_eq!(handle.launch_mode, LaunchMode::Unknown);
    Ok(())
}

#[tokio::test]
async fn unowned_direct_handle_against_malformed_marker_reports_launch_record_error() -> TestResult
{
    for driver in DRIVERS {
        let mut host = FakeHost::new(driver, json!({}))?;
        host.spec.admission = AdmissionWrapper::Direct;
        let handle = host.boot().await?;
        assert_eq!(handle.launch_mode, LaunchMode::Direct);
        assert_eq!(handle.cede_job_id, None);
        let recorded = host.marker()?;
        host.edit_marker(|marker| {
            marker["launch_mode"] = json!("direct");
            marker["cede_job_id"] = json!(JOB);
        })?;
        let events = host.events()?;
        let restarted = host.restarted();
        let expected = "its record claims direct launch yet names a Cede job";

        let inspect_err = restarted
            .inspect(&handle)
            .await
            .err()
            .ok_or("expected inspect error")?;
        assert!(inspect_err.to_string().contains(expected), "{inspect_err}");

        let destroy_err = restarted
            .destroy(&handle)
            .await
            .err()
            .ok_or("expected destroy error")?;
        assert!(destroy_err.to_string().contains(expected), "{destroy_err}");

        // The fake daemons take 300 ms to exit after a `SIGTERM`.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(host.events()?, events);
        assert!(is_running(&handle));
        assert!(handle.primary_disk_path.exists());

        host.edit_marker(|marker| marker.clone_from(&recorded))?;
        host.backend.destroy(&handle).await?;
        assert!(!is_running(&handle));
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn dropping_owning_backend_reaps_exited_child_zombie() -> TestResult {
    let mut host = FakeHost::new(Driver::CloudHypervisor, json!({}))?;
    host.spec.admission = AdmissionWrapper::Direct;
    fs::write(host.path("exit-after-boot"), b"")?;

    let owning = host.restarted();
    let mut handle = owning.prepare(&host.spec).await?;
    owning.boot(&mut handle, &host.spec).await?;
    let pid = handle.pid.ok_or("no pid")?;
    let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));

    wait_until("exited fake VMM never became a zombie", || {
        Ok(fs::read_to_string(&stat_path)?.contains(") Z "))
    })
    .await?;

    // Dropping the backend without calling `wait` or `destroy` must reap the zombie synchronously.
    drop(owning);
    assert!(
        !stat_path.exists(),
        "exited child pid {pid} remained in /proc after backend drop"
    );

    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn dropping_owning_backend_keeps_live_vm_and_unowned_destroy_reaps_it() -> TestResult {
    for driver in DRIVERS {
        let mut host = FakeHost::new(driver, json!({}))?;
        host.spec.admission = AdmissionWrapper::Direct;

        let owning = host.restarted();
        let mut handle = owning.prepare(&host.spec).await?;
        owning.boot(&mut handle, &host.spec).await?;
        let pid = handle.pid.ok_or("no pid")?;
        let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));

        // Dropping the backend must never kill a still-running VM.
        drop(owning);
        // Give any erroneous signal time to take effect (fake daemons exit in 300 ms).
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(pid_matches_live_process(pid, handle.pid_start_ticks));
        assert!(!fs::read_to_string(&stat_path)?.contains(") Z "));
        if let Some(aux_pid) = handle.aux_pid {
            assert!(pid_matches_live_process(
                aux_pid,
                handle.aux_pid_start_ticks
            ));
        }

        let fresh = host.restarted();
        fresh.destroy(&handle).await?;
        assert!(!pid_matches_live_process(pid, handle.pid_start_ticks));
        assert!(
            !stat_path.exists(),
            "stopped orphan VMM pid {pid} remained as a zombie"
        );
        if let Some(aux_pid) = handle.aux_pid {
            assert!(
                !Path::new(&format!("/proc/{aux_pid}/stat")).exists(),
                "stopped orphan helper pid {aux_pid} remained as a zombie"
            );
        }
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

fn count_children_named(expected_comm: &str) -> TestResult<usize> {
    let self_pid = std::process::id();
    let marker = format!("({expected_comm}) ");
    let mut count = 0;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(&marker) else {
            continue;
        };
        let ppid = rest
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|field| field.parse::<u32>().ok());
        if ppid == Some(self_pid) {
            count += 1;
        }
    }
    Ok(count)
}

#[test]
fn lost_cede_stderr_kills_and_reaps_client_while_keeping_pending_reservation() -> TestResult {
    let host = FakeHost::new(Driver::CloudHypervisor, json!({}))?;
    let dir_tag: String = host
        .dir
        .path()
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("smoke")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(9)
        .collect();
    // Stay within Linux TASK_COMM_LEN - 1 (15 bytes) so `/proc/<pid>/stat` matches verbatim.
    let script_name = format!("lcede{dir_tag}");
    let pid_file = host.path("lost-cede.pid");
    let script = format!(
        "#!/bin/sh\necho $$ > \"{}\"\nexec sleep 60\n",
        pid_file.display()
    );
    install(host.dir.path(), &script_name, &script)?;
    let backend = CloudHypervisorBackend::new(host.path("fake-vmm"))
        .with_cede_binary(host.path(&script_name));

    let io_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut handle = io_rt.block_on(backend.prepare(&host.spec))?;
    drop(io_rt);

    let time_only_rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let err = time_only_rt
        .block_on(backend.boot(&mut handle, &host.spec))
        .err()
        .ok_or("expected boot to fail when ChildStderr::from_std fails")?;
    drop(time_only_rt);

    assert!(
        matches!(err, VmError::ControlProtocol(ref msg) if msg.contains("lost the output of")),
        "unexpected error: {err:?}"
    );
    assert_eq!(handle.launch_mode, LaunchMode::Cede);
    assert!(handle.boot_id.is_some());
    let marker = host.marker()?;
    assert_eq!(marker["cede_job_pending"], true, "{marker}");
    assert_eq!(marker["launch_mode"], "cede", "{marker}");

    if let Ok(raw_pid) = fs::read_to_string(&pid_file) {
        let pid: u32 = raw_pid.trim().parse()?;
        assert!(
            !Path::new(&format!("/proc/{pid}/stat")).exists(),
            "spawned cede child pid {pid} was not killed and reaped"
        );
    }
    assert_eq!(
        count_children_named(&script_name)?,
        0,
        "spawned cede child `{script_name}` remained alive or zombie"
    );
    Ok(())
}

async fn wait_after_disconnect(
    lose_service: bool,
    outcome: &Value,
    expected: VmExitStatus,
) -> TestResult {
    let config = if lose_service {
        json!({"lose_service": true})
    } else {
        json!({})
    };
    let host = FakeHost::new(Driver::CloudHypervisor, config)?;
    let handle = host.boot().await?;
    let report =
        json!({"schema": 3, "outcome": outcome, "view": {"stale": false, "state": "completed"}});
    fs::write(host.path("inspect"), report.to_string())?;
    if lose_service {
        fs::write(host.path("lose-service"), b"")?;
    } else {
        let client_pid = handle.pid.ok_or("no pid")?;
        let terminated = terminate_verified_pid(client_pid, handle.pid_start_ticks).await;
        assert_eq!(terminated, TerminateOutcome::Terminated);
        assert!(host.events()?.contains("run got SIGTERM"));
    }

    let status = host.backend.wait(&handle).await?;
    assert_eq!(status, expected);

    fs::remove_file(host.path("inspect"))?;
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn wait_after_cede_client_disconnect_returns_vmm_outcome_from_inspect() -> TestResult {
    // Client disconnects with exit 1 (`lose_service`), inspect reports exited code 0.
    wait_after_disconnect(
        true,
        &json!({"kind": "exited", "code": 0}),
        VmExitStatus {
            code: 0,
            clean_shutdown: true,
        },
    )
    .await?;

    // Client killed with SIGTERM (143), inspect reports exited code 42.
    wait_after_disconnect(
        false,
        &json!({"kind": "exited", "code": 42}),
        VmExitStatus {
            code: 42,
            clean_shutdown: false,
        },
    )
    .await?;

    // Client disconnects, inspect reports signaled (signal 15).
    wait_after_disconnect(
        true,
        &json!({"kind": "signaled", "signal": 15}),
        VmExitStatus {
            code: -1,
            clean_shutdown: false,
        },
    )
    .await
}

#[tokio::test]
async fn wait_after_cede_client_disconnect_fails_closed_without_vmm_exit_status() -> TestResult {
    let cases = [
        (
            "cancelled",
            json!({
                "schema": 3,
                "outcome": {"kind": "cancelled"},
                "view": {"stale": false, "state": "cancelled"},
            })
            .to_string(),
        ),
        (
            "exited without code",
            json!({
                "schema": 3,
                "outcome": {"kind": "exited"},
                "view": {"stale": false, "state": "completed"},
            })
            .to_string(),
        ),
        (
            "exited with code above u8",
            json!({
                "schema": 3,
                "outcome": {"kind": "exited", "code": 256},
                "view": {"stale": false, "state": "completed"},
            })
            .to_string(),
        ),
        (
            "signaled without signal",
            json!({
                "schema": 3,
                "outcome": {"kind": "signaled"},
                "view": {"stale": false, "state": "completed"},
            })
            .to_string(),
        ),
        (
            "signaled with zero signal",
            json!({
                "schema": 3,
                "outcome": {"kind": "signaled", "signal": 0},
                "view": {"stale": false, "state": "completed"},
            })
            .to_string(),
        ),
    ];

    for (label, report) in cases {
        let host = FakeHost::new(Driver::CloudHypervisor, json!({"lose_service": true}))?;
        let handle = host.boot().await?;
        fs::write(host.path("inspect"), report)?;
        fs::write(host.path("lose-service"), b"")?;

        let err = host
            .backend
            .wait(&handle)
            .await
            .err()
            .ok_or_else(|| format!("{label}: wait unexpectedly succeeded"))?;
        assert!(
            matches!(err, VmError::ControlProtocol(_)),
            "{label}: unexpected error {err:?}"
        );

        // Retry wait() with a valid outcome to prove ownership survived the failed wait().
        let valid = json!({
            "schema": 3,
            "outcome": {"kind": "exited", "code": 7},
            "view": {"stale": false, "state": "completed"},
        })
        .to_string();
        fs::write(host.path("inspect"), valid)?;
        assert_eq!(
            host.backend.wait(&handle).await?,
            VmExitStatus {
                code: 7,
                clean_shutdown: false,
            },
            "{label}"
        );

        fs::remove_file(host.path("inspect"))?;
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists(), "{label}");
    }

    Ok(())
}
