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
    ProtocolError, ProtocolErrorCode,
};
use gantry_policy::{AdmissionMode, PolitenessConfig};
use gantry_vm::{
    AdmissionWrapper, BootSpec, GantryReceipt, GuestOs, HostReadiness, LaunchMode, LeaseRecord,
    LeaseState, LeaseStore, RunSpec, VmBackend, VmError, VmExitStatus, VmHandle, VmRuntimeState,
    VmSpec, pid_matches_live_process, probe_host_readiness, read_linux_pid_start_ticks,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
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
    pub(crate) boot_timeouts: Mutex<Vec<Option<Duration>>>,
    /// `boot` fails with this exit code.
    pub(crate) refuse: Mutex<Option<i32>>,
    pub(crate) fail_destroy: AtomicBool,
    pub(crate) destroys: AtomicUsize,
    /// The handle of the latest `destroy`.
    pub(crate) destroyed: Mutex<Option<VmHandle>>,
    /// Once `boot` ends, the leases in this state directory cannot be read or saved any more.
    pub(crate) lose_ledger: Mutex<Option<PathBuf>>,
    pub(crate) no_display: AtomicBool,
    pub(crate) screenshot_delay: Mutex<Option<Duration>>,
    pub(crate) prepare_delay: Mutex<Option<Duration>>,
    pub(crate) lock_ledger_on_boot: Mutex<Option<(PathBuf, Duration)>>,
    pub(crate) fail_boot_timed_out: AtomicBool,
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
        let delay = *lock(&self.prepare_delay);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let disk = spec.runtime_dir.join("rootfs.raw");
        let write = || {
            fs::create_dir_all(&spec.runtime_dir)?;
            fs::write(&disk, "guest disk")
        };
        write().map_err(|source| VmError::Io {
            op: "prepare",
            source,
        })?;
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            instance_id: Some(format!("instance of {}", spec.vm_id)),
            boot_id: None,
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
        };
        write_marker(&handle)?;
        Ok(handle)
    }

    async fn boot(&self, handle: &mut VmHandle, spec: &VmSpec) -> Result<(), VmError> {
        lock(&self.boots).push(spec.admission);
        lock(&self.boot_timeouts).push(spec.boot_timeout);
        let lose = || {
            let ledger = lock(&self.lose_ledger).take();
            ledger
                .map_or(Ok(()), |state_dir| lose_ledger(&state_dir))
                .map_err(|source| VmError::Io {
                    op: "lose ledger",
                    source,
                })
        };
        if let Some((state_dir, time)) = lock(&self.lock_ledger_on_boot).take() {
            lock_ledger(&state_dir, time).map_err(|source| VmError::Io {
                op: "lock ledger",
                source,
            })?;
        }
        if self.fail_boot_timed_out.load(Ordering::Relaxed) {
            return Err(VmError::BootTimedOut("boot deadline exceeded".to_owned()));
        }
        if let Some(code) = *lock(&self.refuse) {
            lose()?;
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
        write_marker(handle)?;
        lose()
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
        let delay = *lock(&self.screenshot_delay);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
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
        *lock(&self.destroyed) = Some(handle.clone());
        if self.fail_destroy.load(Ordering::Relaxed) {
            return Err(VmError::ControlProtocol("VMM did not stop".to_owned()));
        }
        let child = lock(&self.children).remove(&handle.vm_id);
        let result = async {
            if let Some(mut child) = child {
                child.kill().await?;
            }
            remove_if_exists(&handle.primary_disk_path)?;
            let marker = handle.runtime_dir.join(MARKER);
            let recorded: Value = fs::read(&marker)
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default();
            if recorded["instance_id"].as_str() == handle.instance_id.as_deref() {
                remove_if_exists(&marker)?;
            }
            Ok(())
        };
        result.await.map_err(|source| VmError::Io {
            op: "destroy",
            source,
        })
    }
}

const MARKER: &str = ".instance.json";

/// Records the VM in its runtime directory, as the real drivers do. The marker has the fields of the
/// handle that identify it.
fn write_marker(handle: &VmHandle) -> Result<(), VmError> {
    serde_json::to_vec(handle)
        .map_err(io::Error::from)
        .and_then(|marker| fs::write(handle.runtime_dir.join(MARKER), marker))
        .map_err(|source| VmError::Io {
            op: "write marker",
            source,
        })
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

struct IgnoreShutdown;

#[async_trait]
impl ShutdownHook for IgnoreShutdown {
    async fn shutdown(&self, _: bool) -> io::Result<()> {
        Ok(())
    }
}

/// A desktop that is ready and shows one PNG larger than a stream window. Launching a program fails
/// and repeats its secrets, with an error reply if the program is `refuse`.
struct ReadyDesktop {
    fail_screenshot: Arc<Mutex<Option<ProtocolErrorCode>>>,
}

#[async_trait]
impl Desktop for ReadyDesktop {
    fn probe(&self) -> DesktopState {
        DesktopState::DesktopReady
    }

    async fn handle(&self, request: AgentRequest) -> DesktopReply {
        if let AgentRequest::GuiLaunch {
            argv, secret_env, ..
        } = request
        {
            let secrets: Vec<String> = secret_env.0.into_values().collect();
            let detail = format!("cannot start with {}", secrets.join(","));
            let body = if argv == ["refuse"] {
                AgentResponse::ErrorReply {
                    code: ProtocolErrorCode::Internal,
                    message: detail,
                }
            } else if argv == ["lock-err"] {
                AgentResponse::ErrorReply {
                    code: ProtocolErrorCode::DesktopLocked,
                    message: "interactive desktop unavailable".to_owned(),
                }
            } else if argv == ["ok"] {
                AgentResponse::GuiLaunchReply {
                    pid: Some(42),
                    launched: true,
                    desktop_state: DesktopState::DesktopReady,
                    detail: None,
                }
            } else if argv == ["lock"] {
                AgentResponse::GuiLaunchReply {
                    pid: None,
                    launched: false,
                    desktop_state: DesktopState::DesktopLocked,
                    detail: Some("desktop locked during launch".to_owned()),
                }
            } else {
                AgentResponse::GuiLaunchReply {
                    pid: None,
                    launched: false,
                    desktop_state: DesktopState::DesktopReady,
                    detail: Some(detail),
                }
            };
            return DesktopReply {
                body,
                png: Vec::new(),
            };
        }
        if let Some(code) = *lock(&self.fail_screenshot) {
            return DesktopReply {
                body: AgentResponse::ErrorReply {
                    code,
                    message: "interactive desktop unavailable".to_owned(),
                },
                png: Vec::new(),
            };
        }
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
    fail_screenshot: Arc<Mutex<Option<ProtocolErrorCode>>>,
    sessions: Mutex<Vec<JoinHandle<()>>>,
    pub(crate) connections: AtomicUsize,
    /// The agent does not answer, as if the guest had not booted.
    pub(crate) offline: AtomicBool,
    /// Holds back data for the guest that has this text for this long. Every message has the text "".
    pub(crate) stall: Arc<Mutex<Option<(&'static str, Duration)>>>,
}

impl FakeGuest {
    pub(crate) async fn with_desktop() -> TestResult<Self> {
        let (broker, token) = (SessionBroker::new(), BootToken::generate()?);
        let fail_screenshot = Arc::new(Mutex::new(None));
        broker.service_ready();
        let (service, helper) = tokio::io::duplex(64 * 1024);
        let (server, encoded) = (broker.clone(), token.encode());
        tokio::spawn(async move { server.serve(service, &token).await });
        let token = BootToken::parse(encoded.as_bytes())?;
        let desktop = ReadyDesktop {
            fail_screenshot: Arc::clone(&fail_screenshot),
        };
        tokio::spawn(async move { serve_helper(helper, &token, desktop).await });
        eventually("desktop is ready", || {
            Ok(broker.state() == DesktopState::DesktopReady)
        })
        .await?;
        Ok(Self {
            broker: Some(broker),
            fail_screenshot,
            ..Self::default()
        })
    }

    pub(crate) fn with_delayed_desktop(delay: Duration) -> TestResult<Self> {
        let (broker, token) = (SessionBroker::new(), BootToken::generate()?);
        let fail_screenshot = Arc::new(Mutex::new(None));
        broker.service_ready();
        let (service, helper) = tokio::io::duplex(64 * 1024);
        let (server, encoded) = (broker.clone(), token.encode());
        tokio::spawn(async move { server.serve(service, &token).await });
        let token = BootToken::parse(encoded.as_bytes())?;
        let desktop = ReadyDesktop {
            fail_screenshot: Arc::clone(&fail_screenshot),
        };
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = serve_helper(helper, &token, desktop).await;
        });
        Ok(Self {
            broker: Some(broker),
            fail_screenshot,
            ..Self::default()
        })
    }

    pub(crate) fn fail_screenshot_with(&self, code: Option<ProtocolErrorCode>) {
        *lock(&self.fail_screenshot) = code;
    }

    pub(crate) fn lock_desktop(&self) {
        if let Some(broker) = &self.broker {
            broker.set_locked(true);
        }
    }

    pub(crate) fn stall(&self, text: &'static str, time: Duration) {
        *lock(&self.stall) = Some((text, time));
    }

    /// Ends the stall for data that is sent from now on.
    pub(crate) fn clear_stall(&self) {
        *lock(&self.stall) = None;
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
        let (transport, host_side) = DuplexTransport::pair(64 * 1024);
        let (guest_side, guest) = tokio::io::duplex(64 * 1024);
        let bridge = bridge(host_side, guest_side, Arc::clone(&self.stall));
        let mut server = AgentServer::new(IgnoreShutdown);
        if let Some(broker) = &self.broker {
            server = server.with_desktop(broker.clone());
        }
        let session = tokio::spawn(async move {
            let _ = tokio::join!(server.serve(guest), bridge);
        });
        lock(&self.sessions).push(session);
        transport.connect().await
    }
}

/// Copies bytes between the daemon and the guest agent, as slowly as `FakeGuest::stall` says.
async fn bridge(
    host: DuplexStream,
    guest: DuplexStream,
    stall: Arc<Mutex<Option<(&'static str, Duration)>>>,
) {
    let (mut from_host, mut to_host) = tokio::io::split(host);
    let (mut from_guest, mut to_guest) = tokio::io::split(guest);
    let requests = async {
        let mut buffer = vec![0; 64 * 1024];
        while let Ok(len @ 1..) = from_host.read(&mut buffer).await {
            let stall = *lock(&stall);
            if let Some((text, time)) = stall
                && String::from_utf8_lossy(&buffer[..len]).contains(text)
            {
                tokio::time::sleep(time).await;
            }
            if to_guest.write_all(&buffer[..len]).await.is_err() {
                break;
            }
        }
        let _ = to_guest.shutdown().await;
    };
    let replies = async {
        let _ = tokio::io::copy(&mut from_guest, &mut to_host).await;
        let _ = to_host.shutdown().await;
    };
    tokio::join!(requests, replies);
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
            qemu_uefi: Arc::<FakeBackend>::clone(&backend),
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

    /// Changes a lease on disk behind the back of the daemon.
    pub(crate) fn edit(
        &self,
        lease_id: &str,
        change: impl FnOnce(&mut LeaseRecord),
    ) -> TestResult<LeaseRecord> {
        let mut lease = self.stored(lease_id)?;
        change(&mut lease);
        Ok(LeaseStore::open(&self.config.state_dir)?.save(&lease)?)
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

/// Makes every read and write of a lease fail until `restore_ledger`.
pub(crate) fn lose_ledger(state_dir: &Path) -> io::Result<()> {
    fs::rename(state_dir.join("leases"), state_dir.join("leases.away"))
}

pub(crate) fn restore_ledger(state_dir: &Path) -> io::Result<()> {
    fs::rename(state_dir.join("leases.away"), state_dir.join("leases"))
}

/// Makes every write of a lease wait for `time`, or fail if it does not wait that long. The daemon
/// blocks the runtime of the test meanwhile, so this uses a thread.
pub(crate) fn lock_ledger(state_dir: &Path, time: Duration) -> io::Result<()> {
    let lock = fs::File::open(state_dir.join(".leases.lock"))?;
    lock.lock()?;
    std::thread::spawn(move || {
        std::thread::sleep(time);
        drop(lock);
    });
    Ok(())
}

pub(crate) const NO_FILES: [&str; 0] = [];

/// What is left in the runtime directory of a lease, apart from the lock file, which stays.
pub(crate) fn runtime_files(lease: &LeaseRecord) -> TestResult<Vec<String>> {
    let mut names = Vec::new();
    match fs::read_dir(&lease.runtime_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        entries => {
            for entry in entries? {
                names.push(entry?.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names.retain(|name| name != ".runtime.lock");
    names.sort();
    Ok(names)
}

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
