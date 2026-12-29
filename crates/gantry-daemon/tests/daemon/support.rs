use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use gantry_daemon::{
    Backends, DaemonClient, DaemonConfig, DaemonError, DaemonRequest, DaemonResponse, DaemonServer,
    GuestConnector, LeaseManager,
};
use gantry_guest_agent::session_broker::{
    BootToken, Desktop, DesktopReply, SessionBroker, serve_helper,
};
use gantry_guest_agent::{AgentServer, ShutdownHook};
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, AsyncIo, DesktopState, DuplexTransport, GuestTransport,
    ProtocolError,
};
use gantry_policy::{AdmissionMode, PolitenessConfig};
use gantry_vm::{
    AdmissionWrapper, BootSpec, GantryReceipt, GuestOs, HostReadiness, LaunchMode, LeaseRecord,
    LeaseState, LeaseStore, QemuDesktopBackend, RunSpec, VmBackend, VmError, VmExitStatus,
    VmHandle, VmRuntimeState, VmSpec, pid_matches_live_process, probe_host_readiness,
    read_linux_pid_start_ticks,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(crate) const OWNER: &str = "run-1";
pub(crate) const JOB: &str = "889305f0-0e5f-45f9-9bd9-650ea37ee003";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A stand-in VMM: `sleep`, so that lease PIDs belong to a real process.
#[derive(Default)]
pub(crate) struct FakeBackend {
    children: Mutex<HashMap<String, Child>>,
    pub(crate) boots: Mutex<Vec<AdmissionWrapper>>,
    /// `boot` fails with this exit code.
    pub(crate) refuse: Mutex<Option<i32>>,
    pub(crate) fail_destroy: AtomicBool,
    pub(crate) destroys: AtomicUsize,
    pub(crate) no_display: AtomicBool,
}

#[async_trait]
impl VmBackend for FakeBackend {
    fn name(&self) -> &'static str {
        "cloud-hypervisor"
    }

    fn supported_os(&self) -> GuestOs {
        GuestOs::Linux
    }

    fn probe(&self, data_dir: &Path) -> HostReadiness {
        probe_host_readiness(data_dir)
    }

    async fn prepare(&self, spec: &VmSpec) -> Result<VmHandle, VmError> {
        let disk = spec.runtime_dir.join("rootfs.raw");
        let write = || {
            fs::create_dir_all(&spec.runtime_dir)?;
            fs::write(&disk, "guest disk")
        };
        write().map_err(|source| VmError::Io {
            op: "prepare",
            source,
        })?;
        Ok(VmHandle {
            vm_id: spec.vm_id.clone(),
            instance_id: None,
            backend: self.name().to_owned(),
            os: spec.os,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: disk,
            control_socket_path: spec.runtime_dir.join("ch-api.sock"),
            pid: None,
            aux_pid: None,
            pid_start_ticks: None,
            aux_pid_start_ticks: None,
            cede_job_id: None,
            launch_mode: LaunchMode::Unknown,
        })
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        lock(&self.boots).push(spec.admission);
        if let Some(code) = *lock(&self.refuse) {
            return Err(VmError::CommandFailed {
                cmd: "vmm/admission launcher".to_owned(),
                code,
                stderr: "refused".to_owned(),
            });
        }
        let child = Command::new("sleep")
            .arg("300")
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| VmError::Io {
                op: "spawn",
                source,
            })?;
        handle.pid = child.id();
        handle.pid_start_ticks = child.id().and_then(read_linux_pid_start_ticks);
        (handle.launch_mode, handle.cede_job_id) = match spec.admission {
            AdmissionWrapper::Direct => (LaunchMode::Direct, None),
            AdmissionWrapper::Cede { .. } => (LaunchMode::Cede, Some(JOB.to_owned())),
        };
        lock(&self.children).insert(handle.vm_id.clone(), child);
        Ok(())
    }

    async fn inspect(&self, handle: &VmHandle) -> Result<VmRuntimeState, VmError> {
        Ok(match handle.pid {
            None => VmRuntimeState::Prepared,
            Some(pid) if pid_matches_live_process(pid, handle.pid_start_ticks) => {
                VmRuntimeState::Running
            }
            Some(_) => VmRuntimeState::Stopped,
        })
    }

    async fn wait(&self, _: &VmHandle) -> Result<VmExitStatus, VmError> {
        Ok(VmExitStatus {
            code: 0,
            clean_shutdown: true,
        })
    }

    async fn screenshot(&self, _: &VmHandle, output_path: &Path) -> Result<(), VmError> {
        if self.no_display.load(Ordering::Relaxed) {
            return Err(VmError::MissingCapability("no display".to_owned()));
        }
        fs::write(output_path, "P6 host frame").map_err(|source| VmError::Io {
            op: "screendump",
            source,
        })
    }

    async fn destroy(&self, handle: &VmHandle) -> Result<(), VmError> {
        self.destroys.fetch_add(1, Ordering::Relaxed);
        if self.fail_destroy.load(Ordering::Relaxed) {
            return Err(VmError::ControlProtocol("VMM did not stop".to_owned()));
        }
        let child = lock(&self.children).remove(&handle.vm_id);
        let result = async {
            if let Some(mut child) = child {
                child.kill().await?;
            }
            match fs::remove_file(&handle.primary_disk_path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
                _ => Ok(()),
            }
        };
        result.await.map_err(|source| VmError::Io {
            op: "destroy",
            source,
        })
    }
}

struct IgnoreShutdown;

#[async_trait]
impl ShutdownHook for IgnoreShutdown {
    async fn shutdown(&self, _: bool) -> io::Result<()> {
        Ok(())
    }
}

/// A desktop that is ready and shows one PNG larger than a stream window.
struct ReadyDesktop;

#[async_trait]
impl Desktop for ReadyDesktop {
    fn probe(&self) -> DesktopState {
        DesktopState::DesktopReady
    }

    async fn handle(&self, _: AgentRequest) -> DesktopReply {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.resize(100_000, 7);
        DesktopReply {
            body: AgentResponse::ScreenshotReply {
                stream_id: 0,
                width: 640,
                height: 480,
                backend: "dxgi".to_owned(),
                desktop_state: DesktopState::DesktopReady,
            },
            png,
        }
    }
}

/// Connects to the real guest agent, which runs in this process.
#[derive(Default)]
pub(crate) struct FakeGuest {
    broker: Option<SessionBroker>,
    sessions: Mutex<Vec<JoinHandle<()>>>,
    pub(crate) connections: AtomicUsize,
    /// The agent does not answer, as if the guest had not booted.
    pub(crate) offline: AtomicBool,
}

impl FakeGuest {
    pub(crate) async fn with_desktop() -> TestResult<Self> {
        let (broker, token) = (SessionBroker::new(), BootToken::generate()?);
        broker.service_ready();
        let (service, helper) = tokio::io::duplex(64 * 1024);
        let (server, encoded) = (broker.clone(), token.encode());
        tokio::spawn(async move { server.serve(service, &token).await });
        let token = BootToken::parse(encoded.as_bytes())?;
        tokio::spawn(async move { serve_helper(helper, &token, ReadyDesktop).await });
        eventually("desktop is ready", || {
            Ok(broker.state() == DesktopState::DesktopReady)
        })
        .await?;
        Ok(Self {
            broker: Some(broker),
            ..Self::default()
        })
    }

    pub(crate) fn lock_desktop(&self) {
        if let Some(broker) = &self.broker {
            broker.set_locked(true);
        }
    }

    /// Cuts every connection, as if the guest had crashed.
    pub(crate) fn crash(&self) {
        self.offline.store(true, Ordering::Relaxed);
        for session in lock(&self.sessions).drain(..) {
            session.abort();
        }
    }
}

#[async_trait]
impl GuestConnector for FakeGuest {
    async fn connect(&self, _: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        if self.offline.load(Ordering::Relaxed) {
            return Err(ProtocolError::Disconnected);
        }
        self.connections.fetch_add(1, Ordering::Relaxed);
        let (transport, guest) = DuplexTransport::pair(64 * 1024);
        let mut server = AgentServer::new(IgnoreShutdown);
        if let Some(broker) = &self.broker {
            server = server.with_desktop(broker.clone());
        }
        let session = tokio::spawn(async move {
            let _ = server.serve(guest).await;
        });
        lock(&self.sessions).push(session);
        transport.connect().await
    }
}

/// A daemon with its own state directory, serving on a real socket.
pub(crate) struct Host {
    pub(crate) dir: Arc<TempDir>,
    pub(crate) config: DaemonConfig,
    pub(crate) backend: Arc<FakeBackend>,
    pub(crate) guest: Arc<FakeGuest>,
    pub(crate) client: DaemonClient,
    manager: Arc<LeaseManager>,
    server: JoinHandle<()>,
}

impl Host {
    pub(crate) async fn start() -> TestResult<Self> {
        Self::start_with(FakeGuest::default(), |_| {}).await
    }

    pub(crate) async fn start_with(
        guest: FakeGuest,
        configure: impl FnOnce(&mut DaemonConfig),
    ) -> TestResult<Self> {
        let dir = Arc::new(tempfile::tempdir()?);
        let mut config = DaemonConfig::new(dir.path().join("state"));
        // Without the limits that would make the tests depend on how busy this PC is.
        config.admission = AdmissionMode::FallbackHost;
        config.politeness = PolitenessConfig {
            max_cpu_some_avg10: f64::MAX,
            max_io_some_avg10: f64::MAX,
            max_memory_some_avg10: f64::MAX,
            min_free_memory_mib: 0,
        };
        config.cede_bin = dir.path().join("no-cede-here");
        config.ready_timeout = Duration::from_secs(2);
        config.guest_workspace = Some(path_str(&dir.path().join("guest/workspace"))?);
        configure(&mut config);
        Self::serve(dir, config, Arc::default(), Arc::new(guest)).await
    }

    pub(crate) async fn serve(
        dir: Arc<TempDir>,
        config: DaemonConfig,
        backend: Arc<FakeBackend>,
        guest: Arc<FakeGuest>,
    ) -> TestResult<Self> {
        let backends = Backends {
            linux_direct: Arc::<FakeBackend>::clone(&backend),
            qemu_uefi: Arc::new(QemuDesktopBackend::default()),
        };
        let connector = Arc::<FakeGuest>::clone(&guest);
        let manager = LeaseManager::open(config.clone(), backends, connector).await?;
        let socket = config.state_dir.join("gantryd.sock");
        let server = DaemonServer::bind(&socket, Arc::clone(&manager)).await?;
        Ok(Self {
            dir,
            config,
            backend,
            guest,
            client: DaemonClient::new(socket),
            manager,
            server: tokio::spawn(server.run()),
        })
    }

    /// Ends this daemon without any cleanup and starts another on the same state. The VMs run on.
    pub(crate) async fn restart(self) -> TestResult<Self> {
        self.server.abort();
        let _ = self.server.await;
        drop(self.manager);
        let lock = fs::File::open(self.config.state_dir.join("gantryd.lock"))?;
        eventually("the old daemon is gone", || {
            let free = lock.try_lock().is_ok();
            lock.unlock()?;
            Ok(free)
        })
        .await?;
        Self::serve(self.dir, self.config, self.backend, self.guest).await
    }

    /// Asks the daemon to shut down and waits until it has.
    pub(crate) async fn stop(self) -> TestResult {
        self.request(json!({"type": "shutdown"})).await?;
        Ok(tokio::time::timeout(Duration::from_secs(10), self.server).await??)
    }

    /// Sends a request as a CLI would write it.
    pub(crate) async fn request(&self, request: Value) -> TestResult<DaemonResponse> {
        Ok(self
            .client
            .request(&serde_json::from_value(request)?)
            .await?)
    }

    /// Sends a request that must fail.
    pub(crate) async fn refused(&self, request: Value) -> TestResult<DaemonError> {
        let request: DaemonRequest = serde_json::from_value(request)?;
        match self.client.request(&request).await {
            Ok(response) => Err(format!("not refused: {response:?}").into()),
            Err(err) => Ok(err),
        }
    }

    pub(crate) async fn run(&self, spec: Value) -> TestResult<(GantryReceipt, String)> {
        match self.request(json!({"type": "run", "spec": spec})).await? {
            DaemonResponse::RunFinished { receipt, message } => {
                Ok((*receipt, message.unwrap_or_default()))
            }
            other => Err(format!("unexpected response: {other:?}").into()),
        }
    }

    pub(crate) async fn create(&self, changes: Value) -> TestResult<(LeaseRecord, bool)> {
        let lease = json!({
            "type": "create_lease", "owner": OWNER, "os": "linux", "boot": boot(),
            "vcpus": 1, "memory_mib": 64, "ttl_secs": 600, "idle_timeout_secs": 300,
        });
        match self.request(merge(lease, changes)).await? {
            DaemonResponse::LeaseCreated { lease, created } => Ok((*lease, created)),
            other => Err(format!("unexpected response: {other:?}").into()),
        }
    }

    /// Runs a shell command in the guest of a lease.
    pub(crate) async fn shell(&self, lease: &LeaseRecord, script: &str) -> TestResult<ExecResult> {
        match self.request(exec(lease, script, json!({}))).await? {
            DaemonResponse::ExecFinished(result) => Ok(result),
            other => Err(format!("unexpected response: {other:?}").into()),
        }
    }

    pub(crate) async fn reconcile(&self) -> TestResult<(Vec<String>, Vec<String>)> {
        match self.request(json!({"type": "reconcile"})).await? {
            DaemonResponse::Reconciled { released, pending } => Ok((released, pending)),
            other => Err(format!("unexpected response: {other:?}").into()),
        }
    }

    /// Reads a lease from disk, without asking the daemon.
    pub(crate) fn stored(&self, lease_id: &str) -> TestResult<LeaseRecord> {
        let store = LeaseStore::open(&self.config.state_dir)?;
        Ok(store.get(lease_id)?.ok_or("lease not found")?)
    }

    pub(crate) fn only_lease(&self) -> TestResult<LeaseRecord> {
        let leases = LeaseStore::open(&self.config.state_dir)?.list(None)?;
        assert_eq!(leases.len(), 1, "{leases:?}");
        Ok(leases.into_iter().next().ok_or("no lease")?)
    }

    pub(crate) async fn wait_for_state(&self, state: LeaseState) -> TestResult<LeaseRecord> {
        eventually("lease state", || {
            let leases = LeaseStore::open(&self.config.state_dir)?.list(None)?;
            Ok(leases.iter().any(|lease| lease.state == state))
        })
        .await?;
        self.only_lease()
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

pub(crate) use gantry_daemon::ExecResult;

pub(crate) fn boot() -> Value {
    json!({"kind": "linux-direct", "kernel_path": "/k", "initramfs_path": null,
           "base_rootfs_path": "/r"})
}

pub(crate) fn spec(steps: Value, changes: Value) -> Value {
    let mut spec = json!({
        "schema": RunSpec::SCHEMA_V1, "owner": OWNER, "os": "linux", "boot": boot(),
        "vcpus": 1, "memory_mib": 64,
    });
    spec["steps"] = steps;
    merge(spec, changes)
}

pub(crate) fn sh(script: &str) -> Value {
    json!({"kind": "exec", "argv": ["/bin/sh", "-c", script], "timeout_secs": 30})
}

pub(crate) fn exec(lease: &LeaseRecord, script: &str, changes: Value) -> Value {
    let request = json!({
        "type": "exec", "lease_id": lease.lease_id, "owner": lease.owner,
        "argv": ["/bin/sh", "-c", script], "timeout_secs": 30,
    });
    merge(request, changes)
}

pub(crate) fn merge(mut value: Value, changes: Value) -> Value {
    if let (Some(value), Value::Object(changes)) = (value.as_object_mut(), changes) {
        value.extend(changes);
    }
    value
}

pub(crate) fn path_str(path: &Path) -> TestResult<String> {
    Ok(path.to_str().ok_or("path is not UTF-8")?.to_owned())
}

pub(crate) fn boot_spec(dir: &Path) -> BootSpec {
    BootSpec::LinuxDirect {
        kernel_path: dir.join("vmlinuz"),
        initramfs_path: None,
        base_rootfs_path: dir.join("base.raw"),
        extra_cmdline: String::new(),
    }
}

/// Writes an executable. A child of another test could hold a file open that this process wrote, and
/// running it would fail, so `cp` creates it.
pub(crate) fn install(path: &Path, script: &str) -> TestResult {
    let source = path.with_extension("source");
    fs::write(&source, script)?;
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755))?;
    let copied = std::process::Command::new("cp")
        .arg(&source)
        .arg(path)
        .status()?;
    assert!(copied.success());
    Ok(())
}

pub(crate) async fn eventually(
    what: &str,
    mut done: impl FnMut() -> TestResult<bool>,
) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done()? {
        assert!(Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}
