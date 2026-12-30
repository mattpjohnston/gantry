#![cfg(target_os = "linux")]
//! Teardown signals only the process recorded in the handle, never a later one with its PID.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind};
use std::num::NonZeroU32;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gantry_vm::{
    AdmissionWrapper, BootSpec, ClonePolicy, CloudHypervisorBackend, DisplaySpec, GuestOs,
    GuestWorkload, LaunchMode, NetworkSpec, PidCheck, QemuDesktopBackend, TerminateOutcome,
    VmBackend, VmError, VmHandle, VmRuntimeState, VmSpec, check_pid, parse_proc_stat_start_ticks,
    preserve_runtime_files_for_forensics, read_linux_pid_start_ticks, remove_kept_subdir_if_vacant,
    terminate_verified_pid,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The fake QEMU ignores `system_powerdown`, so every teardown waits this long.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(100);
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
        instance_id: None,
        boot_id: None,
        backend: "test".to_owned(),
        os: GuestOs::Linux,
        runtime_dir: dir.to_path_buf(),
        primary_disk_path: disk,
        control_socket_path: dir.join("control.sock"),
        pid: Some(pid),
        aux_pid: None,
        pid_start_ticks,
        aux_pid_start_ticks: None,
        cede_job_id: None,
        launch_mode: LaunchMode::Direct,
    })
}

/// Listens where the handle's VMM would. Only a connection attempt makes `accept` succeed, even
/// after the socket file is gone.
fn listen(handle: &VmHandle) -> TestResult<UnixListener> {
    let listener = UnixListener::bind(&handle.control_socket_path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn assert_never_contacted(listener: &UnixListener) {
    let contact = listener.accept().map_err(|err| err.kind());
    assert!(matches!(contact, Err(ErrorKind::WouldBlock)), "{contact:?}");
}

fn check(pid: u32, start_ticks: Option<u64>) -> PidCheck {
    check_pid(Path::new("/proc"), pid, start_ticks)
}

fn backends() -> [Box<dyn VmBackend>; 2] {
    [
        Box::new(CloudHypervisorBackend::default()),
        Box::new(QemuDesktopBackend::default()),
    ]
}

#[tokio::test]
async fn kept_files_are_deleted_only_from_a_vacant_runtime_directory() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("runtime");
    remove_kept_subdir_if_vacant(&dir, "kept").await?;
    assert!(!dir.exists());

    let kept = dir.join("kept/tpm");
    fs::create_dir_all(&kept)?;
    fs::write(kept.join("state"), "old")?;
    fs::create_dir(dir.join("kept.tmp"))?;
    let handle = unowned_handle(&dir, 1, None)?;
    fs::write(dir.join("rootfs.raw"), "disk of another VM")?;
    fs::write(dir.join(".instance.json"), "{}")?;
    fs::write(tmp.path().join("outside"), "")?;
    for name in [
        "",
        ".",
        "..",
        ".instance.json",
        "../outside",
        "kept/tpm",
        "a\\b",
        "a..b",
        "/etc",
    ] {
        let removed = remove_kept_subdir_if_vacant(&dir, name).await;
        assert!(matches!(removed, Err(VmError::InvalidSpec(_))), "{name:?}");
        let kept = preserve_runtime_files_for_forensics(&handle, name).await;
        assert!(matches!(kept, Err(VmError::InvalidSpec(_))), "{name:?}");
    }
    remove_kept_subdir_if_vacant(&dir, "kept").await?;
    assert!(kept.join("state").exists(), "another VM owns the directory");

    fs::remove_file(dir.join(".instance.json"))?;
    remove_kept_subdir_if_vacant(&dir, "kept").await?;
    assert!(!dir.join("kept").exists() && !dir.join("kept.tmp").exists());
    assert!(dir.join("rootfs.raw").exists() && dir.join(".runtime.lock").exists());
    // Repeating it changes nothing.
    remove_kept_subdir_if_vacant(&dir, "kept").await?;
    Ok(())
}

#[tokio::test]
async fn cancelled_removal_of_kept_files_keeps_the_runtime_lock_until_it_ends() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("runtime");
    let kept = dir.join("kept");
    fs::create_dir_all(&kept)?;
    // Enough files for the removal to still be running when it is cancelled.
    let names: Vec<_> = (0..20_000).map(|n| kept.join(n.to_string())).collect();
    for name in &names {
        fs::write(name, b"")?;
    }
    let removing = tokio::spawn({
        let dir = dir.clone();
        async move { remove_kept_subdir_if_vacant(&dir, "kept").await }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    // Files are removed in the order in which the directory lists them.
    let first = fs::read_dir(&kept)?.next().ok_or("no files")??.path();
    while first.exists() {
        assert!(Instant::now() < deadline, "removal never started");
        tokio::task::yield_now().await;
    }
    removing.abort();
    let _ = removing.await;

    let lock_file = fs::File::open(dir.join(".runtime.lock"))?;
    // Otherwise the removal was over before it could be cancelled, and this would prove nothing.
    assert!(matches!(
        lock_file.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    lock_file.lock()?;
    assert!(!kept.exists(), "the lock was free during the removal");
    Ok(())
}

/// A VM that never booted, with its marker, some files and a disk called `disk_name`.
fn prepared_vm(dir: &Path, disk_name: &str) -> TestResult<VmHandle> {
    fs::create_dir_all(dir.join("tpm"))?;
    fs::write(dir.join("tpm/state"), "tpm")?;
    let disk = dir.join(disk_name);
    fs::write(&disk, "guest disk")?;
    let handle = VmHandle {
        instance_id: Some("instance".to_owned()),
        boot_id: Some("boot".to_owned()),
        primary_disk_path: disk,
        ..unbooted(&unowned_handle(dir, 1, None)?)
    };
    fs::write(dir.join(".instance.json"), serde_json::to_vec(&handle)?)?;
    Ok(handle)
}

#[tokio::test]
async fn kept_files_outlive_the_vm_and_name_the_disk_they_came_from() -> TestResult {
    for disk_name in ["rootfs.raw", "disk.qcow2"] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let handle = prepared_vm(dir, disk_name)?;
        fs::set_permissions(dir.join(disk_name), fs::Permissions::from_mode(0o600))?;
        // An earlier attempt was interrupted.
        fs::create_dir(dir.join("kept.tmp"))?;
        fs::write(dir.join("kept.tmp/partial"), "")?;
        preserve_runtime_files_for_forensics(&handle, "kept").await?;

        let kept = dir.join("kept");
        let (disk, copy) = (
            fs::metadata(dir.join(disk_name))?,
            fs::metadata(kept.join(disk_name))?,
        );
        assert_ne!((copy.dev(), copy.ino()), (disk.dev(), disk.ino()));
        // The second name of the copy keeps its inode from being used again.
        let anchor = fs::metadata(kept.join(".gantry-kept.anchor"))?;
        assert_eq!((copy.nlink(), disk.nlink()), (2, 1));
        assert_eq!((anchor.dev(), anchor.ino()), (copy.dev(), copy.ino()));
        assert_eq!(copy.permissions().mode() & 0o777, 0o400);
        assert_eq!(fs::read_to_string(kept.join("tpm/state"))?, "tpm");
        assert!(!kept.join("partial").exists() && !dir.join("kept.tmp").exists());
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(kept.join(".gantry-kept.json"))?)?;
        assert_eq!(
            record,
            serde_json::json!({"instance_id": "instance", "boot_id": "boot",
                "disk_name": disk_name,
                "source_disk_dev": disk.dev(), "source_disk_ino": disk.ino(),
                "kept_disk_dev": copy.dev(), "kept_disk_ino": copy.ino(),
                "kept_disk_len": "guest disk".len()})
        );

        // Also after a teardown has deleted the disk, and then the marker.
        preserve_runtime_files_for_forensics(&handle, "kept").await?;
        for deleted in [disk_name, ".instance.json"] {
            fs::remove_file(dir.join(deleted))?;
            preserve_runtime_files_for_forensics(&handle, "kept").await?;
        }
        assert_eq!(fs::read_to_string(kept.join(disk_name))?, "guest disk");

        // Without them there is nothing to show that a VM was here.
        remove_kept_subdir_if_vacant(dir, "kept").await?;
        assert!(!kept.exists(), "the read-only copy or its anchor was left");
        let missing = preserve_runtime_files_for_forensics(&handle, "kept").await;
        assert!(missing.is_err() && !kept.exists());
    }
    Ok(())
}

#[tokio::test]
async fn only_files_kept_from_the_same_disk_and_boot_are_accepted() -> TestResult {
    for disk_name in ["rootfs.raw", "disk.qcow2"] {
        for spoof in [
            "no record",
            "hard link",
            "other disk",
            "renamed disk",
            "grown disk",
            "missing anchor",
            "symlinked anchor",
            "other boot",
            "symlinked disk",
            "symlinked record",
            "symlink",
            "file",
        ] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let handle = prepared_vm(dir, disk_name)?;
            preserve_runtime_files_for_forensics(&handle, "kept").await?;
            let (kept, elsewhere) = (dir.join("kept"), dir.join("elsewhere"));
            let (copy, record) = (kept.join(disk_name), kept.join(".gantry-kept.json"));
            let anchor = kept.join(".gantry-kept.anchor");
            match spoof {
                "no record" => fs::remove_file(record)?,
                "hard link" => spoof_with_hard_link(&handle, &kept)?,
                // As long as the original, and it would get the same inode if that was free.
                "other disk" => {
                    fs::remove_file(&copy)?;
                    fs::write(&copy, "other disk")?;
                }
                "renamed disk" => {
                    fs::write(&elsewhere, "other disk")?;
                    fs::rename(&elsewhere, &copy)?;
                }
                "grown disk" => {
                    fs::set_permissions(&copy, fs::Permissions::from_mode(0o600))?;
                    fs::write(&copy, "guest disk and more")?;
                }
                "missing anchor" => fs::remove_file(anchor)?,
                "symlinked anchor" => {
                    fs::remove_file(&anchor)?;
                    symlink(&copy, &anchor)?;
                }
                "other boot" => {
                    fs::write(
                        &record,
                        fs::read_to_string(&record)?.replace("boot\"", "2\""),
                    )?;
                }
                "symlinked disk" => {
                    fs::remove_file(&copy)?;
                    symlink(dir.join(disk_name), &copy)?;
                }
                "symlinked record" => {
                    fs::rename(&record, &elsewhere)?;
                    symlink(&elsewhere, &record)?;
                }
                "symlink" => {
                    fs::rename(&kept, &elsewhere)?;
                    symlink(&elsewhere, &kept)?;
                }
                _ => {
                    fs::remove_dir_all(&kept)?;
                    fs::write(&kept, "")?;
                }
            }
            let refused = preserve_runtime_files_for_forensics(&handle, "kept").await;
            assert!(matches!(refused, Err(VmError::InvalidSpec(_))), "{spoof}");
            let disk = fs::read_to_string(&handle.primary_disk_path)?;
            assert_eq!(disk, "guest disk", "{spoof}");
        }
    }
    Ok(())
}

/// Replaces the kept disk with a hard link to the disk of the VM, and makes the anchor and the record
/// match.
fn spoof_with_hard_link(handle: &VmHandle, kept: &Path) -> TestResult {
    let disk = &handle.primary_disk_path;
    let copy = kept.join(disk.file_name().ok_or("no disk name")?);
    for name in [copy, kept.join(".gantry-kept.anchor")] {
        fs::remove_file(&name)?;
        fs::hard_link(disk, &name)?;
    }
    let path = kept.join(".gantry-kept.json");
    let mut record: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    let shared = fs::metadata(disk)?;
    assert_eq!(record["source_disk_ino"], shared.ino());
    record["kept_disk_dev"] = shared.dev().into();
    record["kept_disk_ino"] = shared.ino().into();
    Ok(fs::write(path, record.to_string())?)
}

#[tokio::test]
async fn hard_linked_evidence_is_refused_also_once_the_disk_is_gone() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let handle = prepared_vm(tmp.path(), "rootfs.raw")?;
    preserve_runtime_files_for_forensics(&handle, "kept").await?;
    spoof_with_hard_link(&handle, &tmp.path().join("kept"))?;
    fs::remove_file(&handle.primary_disk_path)?;
    let refused = preserve_runtime_files_for_forensics(&handle, "kept").await;
    assert!(matches!(refused, Err(VmError::InvalidSpec(_))));
    Ok(())
}

#[tokio::test]
async fn next_vm_in_the_same_directory_cannot_change_kept_files() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for (dir, host, names) in [
        (
            ch_dir.path(),
            FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
            &["rootfs.raw", "vm-config.json"][..],
        ),
        (
            qemu_dir.path(),
            FakeHost::qemu(qemu_dir.path())?,
            &["disk.qcow2", "nvram.qcow2", "tpm/state", "qemu-argv.json"],
        ),
    ] {
        let run_dir = &host.spec.runtime_dir;
        let prepare = async |bytes: &str| -> TestResult<VmHandle> {
            fs::create_dir_all(dir.join("base-tpm"))?;
            for base in ["base.raw", "nvram.fd", "base-tpm/state"] {
                fs::write(dir.join(base), bytes)?;
            }
            let handle = host.backend.prepare(&host.spec).await?;
            // The fake `qemu-img` creates an empty disk. This writes to it as a guest would.
            fs::write(&handle.primary_disk_path, bytes)?;
            Ok(handle)
        };
        let read = |dir: &Path| -> TestResult<Vec<(Vec<u8>, u64)>> {
            let file = |name: &&str| {
                Ok((
                    fs::read(dir.join(name))?,
                    fs::metadata(dir.join(name))?.ino(),
                ))
            };
            names.iter().map(file).collect()
        };
        let first = prepare("vm1-bytes").await?;
        preserve_runtime_files_for_forensics(&first, "kept").await?;
        let kept = read(&run_dir.join("kept"))?;
        // Files with another name must not change either, whatever gave them that name.
        let linked = dir.join("linked");
        fs::create_dir_all(linked.join("tpm"))?;
        for name in names {
            fs::hard_link(run_dir.join(name), linked.join(name))?;
        }
        let links = read(&linked)?;

        let second = prepare("vm2-bytes").await?;
        let active = read(run_dir)?;
        host.backend.destroy(&first).await?;
        assert_eq!(read(&run_dir.join("kept"))?, kept);
        assert_eq!(read(&linked)?, links);
        assert_eq!(read(run_dir)?, active);
        for (index, name) in names.iter().enumerate() {
            assert_ne!(kept[index].1, active[index].1, "{name}");
            // The driver writes the same configuration for both VMs.
            if !["vm-config.json", "qemu-argv.json"].contains(name) {
                assert_eq!(kept[index].0, b"vm1-bytes", "{name}");
                assert_eq!(active[index].0, b"vm2-bytes", "{name}");
            }
        }
        // The kept files are not those of the second VM.
        let refused = preserve_runtime_files_for_forensics(&second, "kept").await;
        assert!(matches!(refused, Err(VmError::InvalidSpec(_))));
        host.backend.destroy(&second).await?;
        assert_eq!(read(&run_dir.join("kept"))?, kept);
    }
    Ok(())
}

#[tokio::test]
async fn stale_handle_cannot_keep_the_files_of_another_vm() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let current = prepared_vm(dir, "rootfs.raw")?;
    fs::create_dir(dir.join("kept.tmp"))?;
    fs::write(dir.join("kept.tmp/of-current"), "")?;
    for (instance_id, boot_id) in [
        (Some("older"), Some("boot")),
        (Some("older"), None),
        (Some("instance"), Some("older boot")),
        (Some("instance"), None),
        (None, None),
    ] {
        let stale = VmHandle {
            instance_id: instance_id.map(str::to_owned),
            boot_id: boot_id.map(str::to_owned),
            ..current.clone()
        };
        let refused = preserve_runtime_files_for_forensics(&stale, "kept").await;
        assert!(
            matches!(refused, Err(VmError::InvalidSpec(_))),
            "{refused:?}"
        );
        assert!(dir.join("kept.tmp/of-current").exists() && !dir.join("kept").exists());
        assert_eq!(fs::metadata(&current.primary_disk_path)?.nlink(), 1);
    }
    Ok(())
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

/// Keeps a worker thread running after the main thread exits, either at once or on `SIGTERM`.
const LEADERLESS: &str = r#"
import ctypes, signal, sys, threading, time
threading.Thread(target=time.sleep, args=(60,)).start()
leave = lambda *_: ctypes.CDLL(None).pthread_exit(None)
on_term = sys.argv[1] == "on-term"
signal.signal(signal.SIGTERM, leave if on_term else signal.SIG_IGN)
print("ready", flush=True)
signal.pause() if on_term else leave()
"#;

fn main_thread_is_zombie(pid: u32) -> TestResult<bool> {
    Ok(fs::read_to_string(format!("/proc/{pid}/stat"))?.contains(") Z "))
}

#[tokio::test]
async fn process_with_an_exited_main_thread_is_still_running() -> TestResult {
    for mode in ["at-once", "on-term"] {
        let tmp = tempfile::tempdir()?;
        let mut process = Sleeper::from_command(
            Command::new("python3")
                .args(["-c", LEADERLESS, mode])
                .stdout(Stdio::piped()),
        )?;
        let stdout = process.child.stdout.take().ok_or("no stdout")?;
        BufReader::new(stdout).read_line(&mut String::new())?;
        if mode == "at-once" {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !main_thread_is_zombie(process.pid())? {
                assert!(Instant::now() < deadline, "main thread never exited");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        let handle = unowned_handle(tmp.path(), process.pid(), Some(process.ticks))?;
        let identity = (process.pid(), Some(process.ticks));
        assert_eq!(check(identity.0, identity.1), PidCheck::Match);
        for backend in backends() {
            assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Running);
        }

        let outcome = terminate_verified_pid(process.pid(), Some(process.ticks)).await;
        assert_eq!(outcome, TerminateOutcome::Terminated, "{mode}");
        assert_eq!(check(identity.0, identity.1), PidCheck::Dead);
        // Already reapable, so every thread had exited when the call returned.
        let status = process.child.try_wait()?.ok_or("still running")?;
        assert_eq!(status.signal(), Some(SIGKILL), "{mode}");
    }
    Ok(())
}

#[tokio::test]
async fn pid_reused_by_a_thread_belongs_to_no_recorded_process() -> TestResult {
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || stopped.recv());
    let mut thread_id = None;
    for entry in fs::read_dir("/proc/self/task")? {
        let id: u32 = entry?.file_name().to_string_lossy().parse()?;
        if id != std::process::id() {
            thread_id = Some(id);
        }
    }
    let thread_id = thread_id.ok_or("no other thread")?;
    let other_ticks = read_linux_pid_start_ticks(thread_id).map(|ticks| ticks + 1);
    assert!(other_ticks.is_some());
    assert_eq!(check(thread_id, other_ticks), PidCheck::Mismatch);
    assert_eq!(check(thread_id, None), PidCheck::Unverifiable);
    let outcome = terminate_verified_pid(thread_id, other_ticks).await;
    assert_eq!(outcome, TerminateOutcome::AlreadyGone);
    drop(stop);
    assert!(thread.join().is_ok());
    Ok(())
}

#[tokio::test]
async fn unproven_process_is_never_signalled() -> TestResult {
    let mut sleeper = Sleeper::spawn()?;
    let (pid, wrong_ticks) = (sleeper.pid(), sleeper.ticks.wrapping_add(1));
    let reused = terminate_verified_pid(pid, Some(wrong_ticks)).await;
    assert_eq!(reused, TerminateOutcome::AlreadyGone);
    let unidentified = terminate_verified_pid(pid, None).await;
    assert!(
        matches!(unidentified, TerminateOutcome::Refused(_)),
        "{unidentified:?}"
    );
    for impossible_pid in [0, 1 << 31] {
        let outcome = terminate_verified_pid(impossible_pid, Some(1)).await;
        assert_eq!(outcome, TerminateOutcome::AlreadyGone);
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
        let listener = listen(&handle)?;

        assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Stopped);
        backend.destroy(&handle).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(sleeper.is_alive()?, "{}", backend.name());
        assert_never_contacted(&listener);
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn backends_fail_and_keep_the_disk_without_a_start_time() -> TestResult {
    for backend in backends() {
        let tmp = tempfile::tempdir()?;
        let mut sleeper = Sleeper::spawn()?;
        let mut handle = unowned_handle(tmp.path(), sleeper.pid(), None)?;
        let is_qemu = backend.name() == "qemu-desktop";
        handle.aux_pid = handle.pid.filter(|_| is_qemu);
        let listener = listen(&handle)?;

        assert!(backend.inspect(&handle).await.is_err());
        let error = backend.destroy(&handle).await.err().ok_or("destroyed")?;
        let reported = error.to_string().matches("may still be running").count();
        assert_eq!(reported, 1, "{error}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(sleeper.is_alive()?, "{}", backend.name());
        assert_never_contacted(&listener);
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

/// Stands in for Cloud Hypervisor, QEMU and swtpm. Logs its `/proc` stat line, the first line of
/// each API request and each QMP command to `<binary>.log`, and answers API requests with `FAKE_STATUS`.
const FAKE_DAEMON: &str = r#"#!/usr/bin/env python3
import re, signal, socket, sys
signal.alarm(60)  # do not outlive a failed test
path = re.search(r"/[^,= ]*/(ch-api|qmp|swtpm)\.sock", " ".join(sys.argv[1:])).group()
log = open(sys.argv[0] + ".log", "a", buffering=1)
log.write(open("/proc/self/stat").read())
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
s.listen(4)
while True:
    conn, _ = s.accept()
    stream = conn.makefile("rb")
    if "qmp" in path:
        try:
            conn.sendall(b'{"QMP": {}}\r\n')
            for command in stream:
                log.write(command.decode())
                conn.sendall(b'{"return": {}}\r\n')
        except OSError:
            pass  # a readiness probe disconnects at once
    request = stream.readline().decode() if "ch-api" in path else ""
    if request:
        log.write(request)
        # Read the whole request, or the client can fail while still sending it.
        size = 0
        while (header := stream.readline().strip().lower()):
            if header.startswith(b"content-length:"):
                size = int(header.split(b":")[1])
        stream.read(size)
        conn.sendall(b"HTTP/1.1 FAKE_STATUS\r\nContent-Length: 0\r\n\r\n")
    stream.close()
    conn.close()
"#;

/// The handle as it was before boot.
fn unbooted(handle: &VmHandle) -> VmHandle {
    VmHandle {
        boot_id: None,
        pid: None,
        pid_start_ticks: None,
        aux_pid: None,
        aux_pid_start_ticks: None,
        launch_mode: LaunchMode::Unknown,
        ..handle.clone()
    }
}

/// A backend that runs fake daemons, and the VM it boots.
struct FakeHost {
    backend: Arc<dyn VmBackend>,
    spec: VmSpec,
    vmm: PathBuf,
}

impl FakeHost {
    fn cloud_hypervisor(dir: &Path, status: &str) -> TestResult<Self> {
        let vmm = install(dir, "fake-ch", &FAKE_DAEMON.replace("FAKE_STATUS", status))?;
        fs::write(dir.join("base.raw"), b"img")?;
        let boot = BootSpec::LinuxDirect {
            kernel_path: dir.join("vmlinux"),
            initramfs_path: None,
            base_rootfs_path: dir.join("base.raw"),
            extra_cmdline: String::new(),
        };
        Ok(Self {
            backend: Arc::new(CloudHypervisorBackend::new(&vmm)),
            spec: spec(dir, boot)?,
            vmm,
        })
    }

    fn qemu(dir: &Path) -> TestResult<Self> {
        let vmm = install(dir, "fake-qemu", FAKE_DAEMON)?;
        let swtpm = install(dir, "fake-swtpm", FAKE_DAEMON)?;
        let create_last_arg = "#!/bin/sh\nfor last; do :; done\n: > \"$last\"\n";
        let qemu_img = install(dir, "fake-qemu-img", create_last_arg)?;
        fs::write(dir.join("nvram.fd"), b"nvram")?;
        fs::create_dir_all(dir.join("base-tpm"))?;
        let boot = BootSpec::QemuUefi {
            base_disk_path: dir.join("base.qcow2"),
            ovmf_code_path: dir.join("ovmf.fd"),
            base_nvram_path: dir.join("nvram.fd"),
            base_tpm_dir: Some(dir.join("base-tpm")),
            secure_boot: false,
            hyperv_enlightenments: false,
        };
        Ok(Self {
            backend: Arc::new(
                QemuDesktopBackend::new(&vmm, qemu_img, swtpm).with_shutdown_grace(SHUTDOWN_GRACE),
            ),
            spec: spec(dir, boot)?,
            vmm,
        })
    }

    async fn boot(&self) -> TestResult<VmHandle> {
        let mut handle = self.backend.prepare(&self.spec).await?;
        self.backend.boot(&mut handle, &self.spec).await?;
        Ok(handle)
    }

    /// A second backend for the same VM, as another daemon would have. It shares no memory with
    /// the first.
    fn other_instance(&self) -> Self {
        let backend: Arc<dyn VmBackend> = if self.backend.name() == "qemu-desktop" {
            Arc::new(
                QemuDesktopBackend::new(
                    &self.vmm,
                    self.vmm.with_file_name("fake-qemu-img"),
                    self.vmm.with_file_name("fake-swtpm"),
                )
                .with_shutdown_grace(SHUTDOWN_GRACE),
            )
        } else {
            Arc::new(CloudHypervisorBackend::new(&self.vmm))
        };
        Self {
            backend,
            spec: self.spec.clone(),
            vmm: self.vmm.clone(),
        }
    }

    /// Whether a VMM was asked to stop through its control socket.
    fn was_asked_to_stop(&self) -> TestResult<bool> {
        let log = self.log()?;
        Ok(log.contains("vm.shutdown") || log.contains("\"quit\""))
    }

    fn log(&self) -> TestResult<String> {
        Ok(fs::read_to_string(self.vmm.with_extension("log"))?)
    }
}

fn install(dir: &Path, name: &str, script: &str) -> TestResult<PathBuf> {
    let (source, path) = (dir.join("script"), dir.join(name));
    fs::write(&source, script)?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
    // Let `cp` create the file. If this process wrote it, a child forked by another test could
    // hold it open for writing, and running it would fail with "Text file busy".
    let copied = Command::new("cp").arg(&source).arg(&path).status()?;
    assert!(copied.success());
    Ok(path)
}

fn spec(dir: &Path, boot: BootSpec) -> TestResult<VmSpec> {
    Ok(VmSpec {
        vm_id: "vm-1".to_owned(),
        os: GuestOs::Linux,
        vcpus: NonZeroU32::MIN,
        memory_mib: NonZeroU32::new(512).ok_or("zero memory")?,
        runtime_dir: dir.join("run"),
        boot,
        network: NetworkSpec::None,
        display: DisplaySpec::None,
        clone_policy: ClonePolicy::AllowFullCopy,
        admission: AdmissionWrapper::Direct,
        boot_timeout: None,
        virtio_fs_socket: None,
        workload: GuestWorkload {
            entrypoint: vec!["/bin/true".to_owned()],
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
        },
    })
}

#[tokio::test]
async fn boot_records_a_start_time_that_another_backend_can_verify() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for host in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let handle = host.boot().await?;
        let pid = handle.pid.ok_or("no pid")?;
        assert!(handle.pid_start_ticks.is_some());
        assert_eq!(handle.pid_start_ticks, read_linux_pid_start_ticks(pid));
        let aux_ticks = handle.aux_pid.and_then(read_linux_pid_start_ticks);
        assert_eq!(handle.aux_pid_start_ticks, aux_ticks);

        // A restarted daemon has the saved handle but not the child process.
        let restarted: Box<dyn VmBackend> = match host.backend.name() {
            "qemu-desktop" => Box::new(QemuDesktopBackend::default()),
            _ => Box::new(CloudHypervisorBackend::default()),
        };
        let saved: VmHandle = serde_json::from_slice(&serde_json::to_vec(&handle)?)?;
        assert_eq!(restarted.inspect(&saved).await?, VmRuntimeState::Running);
        restarted.destroy(&saved).await?;
        assert_eq!(restarted.inspect(&saved).await?, VmRuntimeState::Stopped);
        assert!(!host.was_asked_to_stop()?);
        assert!(!host.backend.wait(&handle).await?.clean_shutdown);
        host.backend.destroy(&handle).await?;
    }
    Ok(())
}

#[tokio::test]
async fn stale_handle_cannot_affect_a_newer_vm_with_the_same_id() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for host in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let backend = Arc::clone(&host.backend);
        let old = host.boot().await?;
        backend.destroy(&old).await?;
        let new = host.boot().await?;
        assert_ne!(old.pid_start_ticks, None);
        assert_ne!(
            (old.pid, old.pid_start_ticks),
            (new.pid, new.pid_start_ticks)
        );
        let log = host.log()?;

        assert_eq!(backend.inspect(&old).await?, VmRuntimeState::Stopped);
        backend.destroy(&old).await?;
        assert_eq!(backend.inspect(&new).await?, VmRuntimeState::Running);
        assert!(new.primary_disk_path.exists() && new.control_socket_path.exists());

        // A handle copied before boot has no PID, so it cannot wait for the new VM.
        let before_boot = unbooted(&new);
        let limit = Duration::from_secs(2);
        let early_wait = tokio::time::timeout(limit, backend.wait(&before_boot)).await?;
        assert!(early_wait.is_err());

        // The same, while the daemon waits on the new VM.
        let waiter = tokio::spawn({
            let (backend, new) = (Arc::clone(&backend), new.clone());
            async move { backend.wait(&new).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(backend.inspect(&old).await?, VmRuntimeState::Stopped);
        assert!(backend.wait(&old).await.is_err());
        backend.destroy(&old).await?;
        // Nor can it claim to have stopped the VM.
        assert!(backend.destroy(&before_boot).await.is_err());
        // Booting the same VM again fails and leaves its handle usable.
        let mut again = new.clone();
        assert!(backend.boot(&mut again, &host.spec).await.is_err());
        assert_eq!(again, new);

        assert_eq!(backend.inspect(&new).await?, VmRuntimeState::Running);
        assert_eq!(host.log()?, log, "the new VMM got a request or restarted");
        assert!(new.primary_disk_path.exists() && new.control_socket_path.exists());
        if let Some(aux_pid) = new.aux_pid {
            assert_eq!(read_linux_pid_start_ticks(aux_pid), new.aux_pid_start_ticks);
        }

        backend.destroy(&new).await?;
        assert!(!waiter.await??.clean_shutdown);
        assert_eq!(backend.inspect(&new).await?, VmRuntimeState::Stopped);
        assert!(!new.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn stale_handle_cannot_delete_files_of_a_vm_booted_by_another_backend() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for first in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let second = first.other_instance();
        let old = first.boot().await?;
        first.backend.destroy(&old).await?;
        let new = second.boot().await?;
        let files = || -> TestResult<Vec<_>> {
            let mut names = Vec::new();
            for entry in fs::read_dir(&new.runtime_dir)? {
                names.push(entry?.file_name());
            }
            names.sort();
            Ok(names)
        };
        let before = files()?;
        fs::write(&new.primary_disk_path, b"live")?;
        assert!(new.primary_disk_path.exists() && new.control_socket_path.exists());

        first.backend.destroy(&old).await?;
        assert_eq!(files()?, before);
        assert!(first.backend.destroy(&unbooted(&new)).await.is_err());
        let mut again = new.clone();
        assert!(first.backend.boot(&mut again, &first.spec).await.is_err());
        assert_eq!(again, new);
        assert!(first.backend.prepare(&first.spec).await.is_err());
        assert_eq!(files()?, before);
        assert_eq!(fs::read(&new.primary_disk_path)?, b"live");
        assert_eq!(second.backend.inspect(&new).await?, VmRuntimeState::Running);

        second.backend.destroy(&new).await?;
        assert_eq!(files()?, [".runtime.lock"]);
    }
    Ok(())
}

#[tokio::test]
async fn exited_vm_is_destroyed_without_contacting_its_replacement() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for first in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let second = first.other_instance();
        let old = first.boot().await?;
        // The first backend still owns these children, and has not noticed that they exited.
        for (pid, ticks) in [
            (old.pid, old.pid_start_ticks),
            (old.aux_pid, old.aux_pid_start_ticks),
        ] {
            if let Some(pid) = pid {
                let outcome = terminate_verified_pid(pid, ticks).await;
                assert_eq!(outcome, TerminateOutcome::Terminated);
            }
        }
        let new = second.boot().await?;

        first.backend.destroy(&old).await?;
        assert!(!first.was_asked_to_stop()?);
        assert_eq!(second.backend.inspect(&new).await?, VmRuntimeState::Running);
        assert!(new.primary_disk_path.exists() && new.control_socket_path.exists());

        // A backend does ask its own running VMM to stop.
        second.backend.destroy(&new).await?;
        assert!(second.was_asked_to_stop()?);
        assert!(!new.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn stale_handle_cannot_delete_files_between_prepare_and_boot() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for first in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let second = first.other_instance();
        let old = first.boot().await?;
        first.backend.destroy(&old).await?;

        let mut new = second.backend.prepare(&second.spec).await?;
        first.backend.destroy(&old).await?;
        assert!(new.primary_disk_path.exists());
        second.backend.boot(&mut new, &second.spec).await?;
        second.backend.destroy(&new).await?;

        assert!(!new.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn handle_that_never_booted_cannot_affect_a_newer_vm() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for host in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let mut old = host.backend.prepare(&host.spec).await?;
        host.backend.destroy(&old).await?;
        assert!(!old.primary_disk_path.exists());

        let mut new = host.backend.prepare(&host.spec).await?;
        assert!(old.instance_id.is_some());
        assert_ne!(old.instance_id, new.instance_id);
        let marker = new.runtime_dir.join(".instance.json");
        let prepared = fs::read(&marker)?;
        host.backend.destroy(&old).await?;
        assert!(new.primary_disk_path.exists());
        assert!(host.backend.boot(&mut old, &host.spec).await.is_err());
        assert_eq!(old, unbooted(&old));
        assert_eq!(fs::read(&marker)?, prepared);

        let instance_id = new.instance_id.clone();
        host.backend.boot(&mut new, &host.spec).await?;
        assert_eq!(new.instance_id, instance_id);
        host.backend.destroy(&old).await?;
        assert_eq!(host.backend.inspect(&new).await?, VmRuntimeState::Running);
        assert!(new.primary_disk_path.exists() && new.control_socket_path.exists());
        host.backend.destroy(&new).await?;
        assert!(!new.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn boot_reports_a_stale_socket_that_it_cannot_remove() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for host in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let mut handle = host.backend.prepare(&host.spec).await?;
        fs::create_dir(&handle.control_socket_path)?;
        let error = host.backend.boot(&mut handle, &host.spec).await;
        assert!(
            matches!(error, Err(VmError::Io { ref op, .. }) if op == "remove stale control socket"),
            "{error:?}"
        );
        assert_eq!(handle, unbooted(&handle));
        host.backend.destroy(&handle).await?;
    }
    Ok(())
}

/// Boots a VM whose VMM fails `vm.create`, and runs `interfere` on the runtime directory after
/// the VMM is recorded there but before it starts.
async fn fail_boot_after(
    dir: &Path,
    interfere: impl FnOnce(&Path) -> std::io::Result<()>,
) -> TestResult<(CloudHypervisorBackend, VmHandle, u64, String)> {
    let host = FakeHost::cloud_hypervisor(dir, "500 Internal Server Error")?;
    let go = dir.join("go");
    let script = format!(
        "#!/bin/sh\nwhile [ ! -e '{}' ]; do sleep 0.01; done\nexec '{}' \"$@\"\n",
        go.display(),
        host.vmm.display()
    );
    let backend = CloudHypervisorBackend::new(install(dir, "delayed-ch", &script)?);
    let mut handle = backend.prepare(&host.spec).await?;
    let run_dir = handle.runtime_dir.clone();
    let booting = tokio::spawn({
        let (backend, spec) = (backend.clone(), host.spec.clone());
        async move {
            let booted = backend.boot(&mut handle, &spec).await;
            (handle, booted)
        }
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let recorded_pid = loop {
        let marker = fs::read(run_dir.join(".instance.json"))?;
        let marker: serde_json::Value = serde_json::from_slice(&marker)?;
        if let Some(pid) = marker["pid"].as_u64() {
            break pid;
        }
        assert!(Instant::now() < deadline, "boot never recorded its VMM");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    interfere(&run_dir)?;
    fs::write(&go, b"")?;
    let (handle, booted) = booting.await?;
    let error = booted.err().ok_or("booted")?.to_string();
    assert!(error.contains("500"), "{error}");
    Ok((backend, handle, recorded_pid, error))
}

#[tokio::test]
async fn failed_boot_that_cannot_lock_leaves_the_vm_for_destroy() -> TestResult {
    let tmp = tempfile::tempdir()?;
    // A directory cannot be opened as a lock file.
    let (backend, handle, recorded_pid, error) = fail_boot_after(tmp.path(), |run_dir| {
        let lock = run_dir.join(".runtime.lock");
        fs::rename(&lock, run_dir.join("moved.lock"))?;
        fs::create_dir(&lock)
    })
    .await?;
    let lock = handle.runtime_dir.join(".runtime.lock");
    let marker = handle.runtime_dir.join(".instance.json");
    assert!(error.contains("open lock file"), "{error}");
    assert_eq!(handle.pid.map(u64::from), Some(recorded_pid));
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Running);
    assert!(marker.exists());

    fs::remove_dir(&lock)?;
    fs::rename(handle.runtime_dir.join("moved.lock"), &lock)?;
    backend.destroy(&handle).await?;
    assert_eq!(backend.inspect(&handle).await?, VmRuntimeState::Stopped);
    assert!(!handle.primary_disk_path.exists() && !marker.exists());
    Ok(())
}

#[tokio::test]
async fn failed_boot_reports_a_marker_that_it_cannot_restore() -> TestResult {
    let tmp = tempfile::tempdir()?;
    // A directory in place of the temporary file makes the write fail.
    let (backend, handle, _, error) = fail_boot_after(tmp.path(), |run_dir| {
        fs::create_dir(run_dir.join(".instance.json.tmp"))
    })
    .await?;
    assert!(error.contains("restoring .instance.json failed"), "{error}");
    assert_eq!(handle, unbooted(&handle));
    backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

/// A swtpm that makes the next marker write fail for as long as it runs. Once it is recorded in the
/// marker, it saves a copy as `<binary>.marker` and becomes the `sleeper` beside it, run from
/// `.instance.json.tmp`: a running program cannot be opened for writing. `sleeper` then moves the
/// socket into place. Errors go to `<binary>.err`, including those of `sleeper`.
const MARKER_BLOCKING_SWTPM: &str = r#"#!/usr/bin/env python3
import json, os, re, shutil, signal, socket, sys, time
os.dup2(os.open(sys.argv[0] + ".err", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644), 2)
signal.alarm(60)  # do not outlive a failed test
path = re.search(r"path=(.*)", sys.argv[-1]).group(1)
marker = os.path.join(os.path.dirname(path), ".instance.json")
def recorded_pid():
    with open(marker) as f:
        return json.load(f).get("aux_pid")
while recorded_pid() != os.getpid():
    time.sleep(0.005)
shutil.copyfile(marker, sys.argv[0] + ".marker")
program = marker + ".tmp"
shutil.copyfile(os.path.join(os.path.dirname(sys.argv[0]), "sleeper"), program)
os.chmod(program, 0o755)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path + ".tmp")
s.listen(4)
s.set_inheritable(True)
os.execv(program, [program, path + ".tmp", path])
"#;

/// Compiles a program that renames its first argument to its second and sleeps for a minute. A copy
/// of the system's `sleep` may not run under another name: the one from uutils, in Ubuntu 26.04,
/// exits.
fn build_sleeper(dir: &Path) -> TestResult {
    let source = dir.join("sleeper.rs");
    fs::write(
        &source,
        r"fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    std::fs::rename(&args[1], &args[2])?;
    std::thread::sleep(std::time::Duration::from_secs(60));
    Ok(())
}
",
    )?;
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = Command::new(rustc)
        .arg("-o")
        .arg(dir.join("sleeper"))
        .arg(&source)
        .output()?;
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn failed_boot_leaves_a_missing_marker_missing() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (backend, handle, _, error) = fail_boot_after(tmp.path(), |run_dir| {
        fs::remove_file(run_dir.join(".instance.json"))
    })
    .await?;
    let marker = handle.runtime_dir.join(".instance.json");
    assert!(!error.contains(".instance.json"), "{error}");
    assert_eq!(handle, unbooted(&handle));
    assert!(!marker.exists());
    backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists() && !marker.exists());
    Ok(())
}

#[tokio::test]
async fn failed_second_marker_write_removes_the_recorded_swtpm() -> TestResult {
    fail_second_marker_write(false).await
}

/// Without instance IDs, the partial marker is matched to the VM by swtpm alone.
#[tokio::test]
async fn failed_second_marker_write_restores_a_legacy_marker_without_an_instance_id() -> TestResult
{
    fail_second_marker_write(true).await
}

#[tokio::test]
async fn legacy_partial_marker_protects_a_running_process_until_it_exits() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let host = FakeHost::cloud_hypervisor(tmp.path(), "204 No Content")?;
    let mut sleeper = Sleeper::spawn()?;
    // Prepared by a version that recorded neither instance IDs nor every field.
    let mut handle = host.backend.prepare(&host.spec).await?;
    handle.instance_id = None;
    let marker = handle.runtime_dir.join(".instance.json");
    let partial = serde_json::json!({"pid": sleeper.pid(), "pid_start_ticks": sleeper.ticks});
    fs::write(&marker, partial.to_string())?;

    assert!(host.backend.prepare(&host.spec).await.is_err());
    assert!(host.backend.boot(&mut handle, &host.spec).await.is_err());
    assert!(host.backend.destroy(&handle).await.is_err());
    assert!(sleeper.is_alive()?);
    assert!(handle.primary_disk_path.exists());
    assert_eq!(fs::read_to_string(&marker)?, partial.to_string());

    // Even the handle that recorded this process may not stop it: it can be a `cede run` client.
    handle.pid = Some(sleeper.pid());
    handle.pid_start_ticks = Some(sleeper.ticks);
    assert!(host.backend.destroy(&handle).await.is_err());
    assert!(sleeper.is_alive()?);

    // It may once both record that the process is the VMM itself.
    let mut direct = partial;
    direct["launch_mode"] = "direct".into();
    fs::write(&marker, direct.to_string())?;
    handle.launch_mode = LaunchMode::Direct;
    host.backend.destroy(&handle).await?;
    assert_eq!(sleeper.child.wait()?.signal(), Some(SIGTERM));
    assert!(!handle.primary_disk_path.exists() && !marker.exists());
    Ok(())
}

/// Boots a VM whose marker records only swtpm when the next write to it fails. With `legacy`, the
/// VM was prepared by a version without instance IDs.
async fn fail_second_marker_write(legacy: bool) -> TestResult {
    let tmp = tempfile::tempdir()?;
    let host = FakeHost::qemu(tmp.path())?;
    build_sleeper(tmp.path())?;
    let swtpm = install(tmp.path(), "fake-swtpm", MARKER_BLOCKING_SWTPM)?;
    let mut handle = host.backend.prepare(&host.spec).await?;
    let marker = handle.runtime_dir.join(".instance.json");
    let read_marker = |path: &Path| -> TestResult<serde_json::Value> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    };
    let mut prepared = read_marker(&marker)?;
    if legacy {
        handle.instance_id = None;
        prepared["instance_id"].take();
        fs::write(&marker, "{}")?;
    }

    let error = host.backend.boot(&mut handle, &host.spec).await;
    assert!(
        matches!(error, Err(VmError::Io { ref op, .. }) if op == "write .instance.json"),
        "{error:?}; swtpm: {}",
        fs::read_to_string(swtpm.with_extension("err")).unwrap_or_default()
    );
    // The first write had recorded swtpm alone.
    let first = read_marker(&swtpm.with_extension("marker"))?;
    assert!(first["aux_pid"].is_u64() && first["pid"].is_null());
    assert_eq!(first["instance_id"].as_str(), handle.instance_id.as_deref());

    assert_eq!(handle, unbooted(&handle));
    assert_eq!(read_marker(&marker)?, prepared);

    // The same VM can be booted again.
    install(tmp.path(), "fake-swtpm", FAKE_DAEMON)?;
    host.backend.boot(&mut handle, &host.spec).await?;
    host.backend.destroy(&handle).await?;
    assert!(!handle.primary_disk_path.exists() && !marker.exists());
    Ok(())
}

#[tokio::test]
async fn failed_boot_keeps_a_marker_that_names_another_running_process() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let sleeper = Sleeper::spawn()?;
    // As if a copy of the handle, with the same instance ID, was booted by another backend.
    let mut replaced = Vec::new();
    let (_, handle, _, _) = fail_boot_after(tmp.path(), |run_dir| {
        let path = run_dir.join(".instance.json");
        let mut marker: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        marker["pid"] = sleeper.pid().into();
        marker["pid_start_ticks"] = sleeper.ticks.into();
        replaced = marker.to_string().into_bytes();
        fs::write(&path, &replaced)
    })
    .await?;
    assert_eq!(handle, unbooted(&handle));
    assert_eq!(
        fs::read(handle.runtime_dir.join(".instance.json"))?,
        replaced
    );
    Ok(())
}

#[tokio::test]
async fn stale_handle_cannot_affect_a_newer_vm_after_its_boot_failed() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let qemu = FakeHost::qemu(qemu_dir.path())?;
    // This VMM exits before it opens its control socket. swtpm has started by then.
    install(qemu_dir.path(), "fake-qemu", "#!/bin/sh\nexit 1\n")?;
    for host in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "500 Internal Server Error")?,
        qemu,
    ] {
        let mut old = host.backend.prepare(&host.spec).await?;
        host.backend.destroy(&old).await?;

        let mut new = host.backend.prepare(&host.spec).await?;
        let marker = new.runtime_dir.join(".instance.json");
        let (prepared, disk) = (fs::read(&marker)?, new.primary_disk_path.clone());
        fs::write(&disk, b"new")?;
        assert!(host.backend.boot(&mut new, &host.spec).await.is_err());
        assert_eq!(new, unbooted(&new));
        assert_eq!(fs::read(&marker)?, prepared);

        host.backend.destroy(&old).await?;
        let error = host.backend.boot(&mut old, &host.spec).await;
        assert!(matches!(error, Err(VmError::InvalidSpec(_))), "{error:?}");
        assert_eq!(fs::read(&marker)?, prepared);
        assert_eq!(fs::read(&disk)?, b"new");

        host.backend.destroy(&new).await?;
        assert!(!disk.exists() && !marker.exists());
    }
    Ok(())
}

#[tokio::test]
async fn prepare_rejects_a_directory_with_an_unverifiable_process() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let host = FakeHost::cloud_hypervisor(tmp.path(), "204 No Content")?;
    let disk = host.backend.prepare(&host.spec).await?.primary_disk_path;
    fs::write(&disk, b"live")?;
    let marker = host.spec.runtime_dir.join(".instance.json");
    fs::write(marker, format!("{{\"pid\":{}}}", std::process::id()))?;
    assert!(host.backend.prepare(&host.spec).await.is_err());
    assert_eq!(fs::read(&disk)?, b"live");
    Ok(())
}

#[tokio::test]
async fn destroy_stops_nothing_until_it_holds_the_runtime_lock() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let host = FakeHost::cloud_hypervisor(tmp.path(), "204 No Content")?;
    let handle = host.boot().await?;
    let lock = fs::File::open(handle.runtime_dir.join(".runtime.lock"))?;
    lock.lock()?;
    let destroying = tokio::spawn({
        let (backend, handle) = (Arc::clone(&host.backend), handle.clone());
        async move { backend.destroy(&handle).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!host.was_asked_to_stop()?);
    assert_eq!(
        host.backend.inspect(&handle).await?,
        VmRuntimeState::Running
    );
    assert!(handle.primary_disk_path.exists());
    lock.unlock()?;
    destroying.await??;
    assert!(!handle.primary_disk_path.exists());
    Ok(())
}

#[tokio::test]
async fn cancelled_destroy_keeps_the_runtime_lock_until_deletion_ends() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let host = FakeHost::qemu(tmp.path())?;
    let handle = host.boot().await?;
    // Enough files for the deletion to still be running when it is cancelled.
    let tpm_dir = handle.runtime_dir.join("tpm");
    for number in 0..20_000 {
        fs::write(tpm_dir.join(number.to_string()), b"")?;
    }
    let destroying = tokio::spawn({
        let (backend, handle) = (Arc::clone(&host.backend), handle.clone());
        async move { backend.destroy(&handle).await }
    });
    // The TPM directory goes last, after this file.
    let deadline = Instant::now() + Duration::from_secs(30);
    while handle.runtime_dir.join("qemu-argv.json").exists() {
        assert!(Instant::now() < deadline, "deletion never started");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    tokio::time::sleep(Duration::from_millis(5)).await;
    destroying.abort();
    let _ = destroying.await;

    fs::File::open(handle.runtime_dir.join(".runtime.lock"))?.lock()?;
    assert!(!tpm_dir.exists());
    assert!(!handle.runtime_dir.join(".instance.json").exists());
    Ok(())
}

#[tokio::test]
async fn failed_marker_write_reaps_the_children() -> TestResult {
    let (ch_dir, qemu_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for host in [
        FakeHost::cloud_hypervisor(ch_dir.path(), "204 No Content")?,
        FakeHost::qemu(qemu_dir.path())?,
    ] {
        let mut handle = host.backend.prepare(&host.spec).await?;
        // A directory in place of the temporary file makes the write fail.
        fs::create_dir(handle.runtime_dir.join(".instance.json.tmp"))?;
        let error = host.backend.boot(&mut handle, &host.spec).await;
        assert!(
            matches!(error, Err(VmError::Io { ref op, .. }) if op.contains(".instance.json")),
            "{error:?}"
        );
        assert_eq!(handle, unbooted(&handle));
        let run_dir = handle.runtime_dir.display().to_string();
        for entry in fs::read_dir("/proc")? {
            let cmdline = fs::read(entry?.path().join("cmdline")).unwrap_or_default();
            assert!(!String::from_utf8_lossy(&cmdline).contains(&run_dir));
        }
        host.backend.destroy(&handle).await?;
        assert!(!handle.primary_disk_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn failed_boot_reaps_the_vmm_and_clears_its_pid() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let host = FakeHost::cloud_hypervisor(tmp.path(), "500 Internal Server Error")?;
    let mut handle = host.backend.prepare(&host.spec).await?;
    assert!(host.backend.boot(&mut handle, &host.spec).await.is_err());
    assert_eq!((handle.pid, handle.pid_start_ticks), (None, None));

    // An unreaped child would still have its stat file, with the same start time.
    let log = host.log()?;
    let stat = log.lines().next().ok_or("the fake VMM never ran")?;
    let pid = stat.split(' ').next().ok_or("no pid")?.parse()?;
    let ticks = parse_proc_stat_start_ticks(stat);
    assert!(ticks.is_some());
    assert_ne!(read_linux_pid_start_ticks(pid), ticks);

    // The same VM can be booted again, and so can a new one with its ID.
    let error = host.backend.boot(&mut handle, &host.spec).await;
    assert!(format!("{error:?}").contains("500"), "{error:?}");
    let mut retry = host.backend.prepare(&host.spec).await?;
    let error = host.backend.boot(&mut retry, &host.spec).await;
    assert!(format!("{error:?}").contains("500"), "{error:?}");
    Ok(())
}
