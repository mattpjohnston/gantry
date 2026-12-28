#![cfg(target_os = "linux")]
//! Teardown signals only the process recorded in the handle, never a later one with its PID.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, DisplaySpec, GuestOs,
    GuestWorkload, NetworkSpec, QemuDesktopBackend, TerminateOutcome, VmBackend, VmError, VmHandle,
    VmRuntimeState, VmSpec, read_linux_pid_start_ticks, terminate_verified_pid,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;

/// A `sleep 60` that is killed and reaped even when an assertion fails.
struct Sleeper {
    child: Child,
    ticks: u64,
}

impl Sleeper {
    fn spawn() -> TestResult<Self> {
        Self::from_command(Command::new("sleep").arg("60"))
    }

    fn from_command(command: &mut Command) -> TestResult<Self> {
        let child = command.spawn()?;
        let ticks = read_linux_pid_start_ticks(child.id()).ok_or("no start time")?;
        Ok(Self { child, ticks })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_alive(&mut self) -> TestResult<bool> {
        Ok(self.child.try_wait()?.is_none())
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A handle from another process, as a restarted daemon would load it.
fn unowned_handle(dir: &Path, pid: u32, pid_start_ticks: Option<u64>) -> TestResult<VmHandle> {
    let disk = dir.join("disk.raw");
    fs::write(&disk, b"disk")?;
    Ok(VmHandle {
        vm_id: "vm-1".to_owned(),
        backend: "test".to_owned(),
        os: GuestOs::Linux,
        runtime_dir: dir.to_path_buf(),
        primary_disk_path: disk,
        control_socket_path: dir.join("control.sock"),
        pid: Some(pid),
        aux_pid: None,
        pid_start_ticks,
        aux_pid_start_ticks: None,
    })
}

fn backends() -> [Box<dyn VmBackend>; 2] {
    [
        Box::new(CloudHypervisorBackend::default()),
        Box::new(QemuDesktopBackend::default()),
    ]
}

#[tokio::test]
async fn verified_process_is_terminated() -> TestResult {
    let mut sleeper = Sleeper::spawn()?;
    let outcome = terminate_verified_pid(sleeper.pid(), Some(sleeper.ticks)).await;
    assert_eq!(outcome, TerminateOutcome::Terminated);
    assert_eq!(sleeper.child.wait()?.signal(), Some(SIGTERM));

    let again = terminate_verified_pid(sleeper.pid(), Some(sleeper.ticks)).await;
    assert_eq!(again, TerminateOutcome::AlreadyGone);
    Ok(())
}

#[tokio::test]
async fn process_that_ignores_sigterm_is_killed() -> TestResult {
    let mut sleeper =
        Sleeper::from_command(Command::new("sh").args(["-c", "trap '' TERM; exec sleep 60"]))?;
    // The trap is in place once the shell has become `sleep`.
    let comm = format!("/proc/{}/comm", sleeper.pid());
    let deadline = Instant::now() + Duration::from_secs(10);
    while fs::read_to_string(&comm)?.trim() != "sleep" {
        assert!(Instant::now() < deadline, "sh never ran sleep");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let outcome = terminate_verified_pid(sleeper.pid(), Some(sleeper.ticks)).await;
    assert_eq!(outcome, TerminateOutcome::Terminated);
    assert_eq!(sleeper.child.wait()?.signal(), Some(SIGKILL));
    Ok(())
}

#[tokio::test]
async fn unproven_process_is_never_signalled() -> TestResult {
    let mut sleeper = Sleeper::spawn()?;
    let (pid, wrong_ticks) = (sleeper.pid(), sleeper.ticks.wrapping_add(1));
    let reused = terminate_verified_pid(pid, Some(wrong_ticks)).await;
    assert_eq!(reused, TerminateOutcome::AlreadyGone);
    for (pid, ticks) in [(pid, None), (0, Some(1)), (u32::MAX, Some(1))] {
        let outcome = terminate_verified_pid(pid, ticks).await;
        assert!(
            matches!(outcome, TerminateOutcome::Refused(_)),
            "{pid}: {outcome:?}"
        );
    }
    // A signal sent above would end `sleep` well within this time.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(sleeper.is_alive()?);
    Ok(())
}

#[tokio::test]
async fn backends_leave_a_process_that_reused_the_pid_alone() -> TestResult {
    for backend in backends() {
        let tmp = tempfile::tempdir()?;
        let mut sleeper = Sleeper::spawn()?;
        let wrong_ticks = Some(sleeper.ticks.wrapping_add(1));
        let mut handle = unowned_handle(tmp.path(), sleeper.pid(), wrong_ticks)?;
        handle.aux_pid = handle.pid;
        handle.aux_pid_start_ticks = wrong_ticks;

        assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Stopped);
        backend.destroy(&handle).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(sleeper.is_alive()?, "{}", backend.name());
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn backends_fail_and_keep_the_disk_without_a_start_time() -> TestResult {
    for backend in backends() {
        let tmp = tempfile::tempdir()?;
        let mut sleeper = Sleeper::spawn()?;
        let handle = unowned_handle(tmp.path(), sleeper.pid(), None)?;

        assert!(backend.inspect(&handle).await.is_err());
        assert!(backend.destroy(&handle).await.is_err());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(sleeper.is_alive()?, "{}", backend.name());
        assert!(handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn backends_stop_the_recorded_vmm_and_helper() -> TestResult {
    for backend in backends() {
        let tmp = tempfile::tempdir()?;
        let (mut vmm, mut helper) = (Sleeper::spawn()?, Sleeper::spawn()?);
        let mut handle = unowned_handle(tmp.path(), vmm.pid(), Some(vmm.ticks))?;
        if backend.name() == "qemu-desktop" {
            handle.aux_pid = Some(helper.pid());
            handle.aux_pid_start_ticks = Some(helper.ticks);
        }
        assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Running);
        backend.destroy(&handle).await?;
        assert_eq!(vmm.child.wait()?.signal(), Some(SIGTERM));
        assert_eq!(helper.is_alive()?, handle.aux_pid.is_none());
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

/// Accepts API requests on `--api-socket` and answers each with the status in `FAKE_STATUS`.
const FAKE_VMM: &str = r#"#!/usr/bin/env python3
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[2])
s.listen(4)
while True:
    conn, _ = s.accept()
    if conn.recv(65536):
        conn.sendall(b"HTTP/1.1 FAKE_STATUS\r\nContent-Length: 0\r\n\r\n")
    conn.close()
"#;

/// Boots a fake VMM that answers every request with `status`.
async fn boot_fake_vmm(
    dir: &Path,
    status: &str,
) -> TestResult<(CloudHypervisorBackend, VmHandle, Result<(), VmError>)> {
    let binary = dir.join("fake-ch.py");
    fs::write(&binary, FAKE_VMM.replace("FAKE_STATUS", status))?;
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755))?;
    fs::write(dir.join("base.raw"), b"img")?;
    let spec = VmSpec {
        vm_id: "vm-1".to_owned(),
        os: GuestOs::Linux,
        vcpus: NonZeroU32::MIN,
        memory_mib: NonZeroU32::new(512).ok_or("zero memory")?,
        runtime_dir: dir.join("run"),
        boot: BootSpec::LinuxDirect {
            kernel_path: dir.join("vmlinux"),
            initramfs_path: None,
            base_rootfs_path: dir.join("base.raw"),
            extra_cmdline: String::new(),
        },
        network: NetworkSpec::None,
        display: DisplaySpec::None,
        clone_policy: ClonePolicy::AllowFullCopy,
        admission: AdmissionWrapper::Direct,
        virtio_fs_socket: None,
        workload: GuestWorkload {
            entrypoint: vec!["/bin/true".to_owned()],
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
        },
    };
    let backend = CloudHypervisorBackend::new(&binary);
    let mut handle = backend.prepare(&spec).await?;
    let booted = backend.boot(&mut handle, &spec).await;
    Ok((backend, handle, booted))
}

#[tokio::test]
async fn boot_records_a_start_time_that_another_backend_can_verify() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (owner, handle, booted) = boot_fake_vmm(tmp.path(), "204 No Content").await?;
    booted?;
    let pid = handle.pid.ok_or("no pid")?;
    assert!(handle.pid_start_ticks.is_some());
    assert_eq!(handle.pid_start_ticks, read_linux_pid_start_ticks(pid));

    // A restarted daemon has the saved handle but not the child process.
    let restarted = CloudHypervisorBackend::default();
    let saved: VmHandle = serde_json::from_slice(&serde_json::to_vec(&handle)?)?;
    assert_eq!(restarted.inspect(&saved).await?, VmRuntimeState::Running);
    restarted.destroy(&saved).await?;
    assert_eq!(restarted.inspect(&saved).await?, VmRuntimeState::Stopped);
    assert!(!owner.wait(&handle).await?.clean_shutdown);
    Ok(())
}

#[tokio::test]
async fn failed_boot_reaps_the_vmm_and_clears_its_pid() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (_, handle, booted) = boot_fake_vmm(tmp.path(), "500 Internal Server Error").await?;
    assert!(booted.is_err());
    assert_eq!((handle.pid, handle.pid_start_ticks), (None, None));
    // No process still has the fake VMM's path on its command line.
    let binary = tmp.path().join("fake-ch.py").display().to_string();
    for entry in fs::read_dir("/proc")? {
        let cmdline = fs::read(entry?.path().join("cmdline")).unwrap_or_default();
        assert!(!String::from_utf8_lossy(&cmdline).contains(&binary));
    }
    Ok(())
}
