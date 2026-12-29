use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use gantry_daemon::{
    Backends, DaemonClient, DaemonConfig, DaemonRequest, DaemonResponse, DaemonServer,
    LeaseManager, SocketConnector, read_message, write_message,
};
use gantry_guest_agent::session_broker::{
    BootToken, Desktop, DesktopReply, SessionBroker, serve_helper,
};
use gantry_guest_agent::{AgentServer, ShutdownHook};
use gantry_guest_protocol::{AgentRequest, AgentResponse, DesktopState};
use gantry_policy::{AdmissionMode, PolitenessConfig};
use gantry_vm::{
    GuestOs, HostReadiness, LaunchMode, VmBackend, VmError, VmExitStatus, VmHandle, VmRuntimeState,
    VmSpec, pid_matches_live_process, probe_host_readiness, read_linux_pid_start_ticks,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixListener;
use tokio::process::{Child, Command};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(crate) const OWNER: &str = "run-1";
/// Long enough for a busy PC. A command that takes this long hangs.
const LIMIT: Duration = Duration::from_secs(60);

// What `async_trait` makes of an `async fn`. Written out here so that the CLI does not need that
// crate for its tests alone.
type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A VM is a `sleep` process, and the real guest agent serving `agent.sock` from this process.
#[derive(Default)]
pub(crate) struct FakeVmm {
    running: Mutex<Vec<(String, Child, JoinHandle<()>)>>,
    /// VMs boot, but their agent never answers.
    pub(crate) no_agent: AtomicBool,
    pub(crate) fail_destroy: AtomicBool,
}

impl FakeVmm {
    /// Cuts every connection to a guest, as if it had crashed.
    pub(crate) fn crash_guests(&self) {
        for (_, _, agent) in lock(&self.running).iter() {
            agent.abort();
        }
    }

    async fn start(&self, handle: &mut VmHandle) -> io::Result<()> {
        let child = Command::new("sleep")
            .arg("300")
            .kill_on_drop(true)
            .spawn()?;
        handle.pid = child.id();
        handle.pid_start_ticks = child.id().and_then(read_linux_pid_start_ticks);
        handle.launch_mode = LaunchMode::Direct;
        let agent = if self.no_agent.load(Ordering::Relaxed) {
            tokio::spawn(std::future::ready(()))
        } else {
            let socket = handle.runtime_dir.join("agent.sock");
            let _ = fs::remove_file(&socket);
            let listener = UnixListener::bind(&socket)?;
            let desktop = desktop().await?;
            tokio::spawn(serve_agent(listener, desktop))
        };
        lock(&self.running).push((handle.vm_id.clone(), child, agent));
        write_marker(handle)
    }

    async fn stop(&self, handle: &VmHandle) -> io::Result<()> {
        let stopped = {
            let mut running = lock(&self.running);
            let index = running.iter().position(|(id, ..)| *id == handle.vm_id);
            index.map(|index| running.remove(index))
        };
        if let Some((_, mut child, agent)) = stopped {
            agent.abort();
            child.kill().await?;
        }
        for path in [&handle.primary_disk_path, &marker(handle)] {
            match fs::remove_file(path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
                _ => {}
            }
        }
        Ok(())
    }
}

/// Where the real drivers record which VM the files in a runtime directory belong to.
fn marker(handle: &VmHandle) -> PathBuf {
    handle.runtime_dir.join(".instance.json")
}

fn write_marker(handle: &VmHandle) -> io::Result<()> {
    fs::write(marker(handle), serde_json::to_vec(handle)?)
}

/// Dropping this future also ends the sessions.
async fn serve_agent(listener: UnixListener, desktop: SessionBroker) {
    let mut sessions = JoinSet::new();
    while let Ok((stream, _)) = listener.accept().await {
        let server = AgentServer::new(IgnoreShutdown).with_desktop(desktop.clone());
        sessions.spawn(async move { server.serve(stream).await });
    }
}

async fn desktop() -> io::Result<SessionBroker> {
    let token = || BootToken::parse("ab".repeat(32).as_bytes()).map_err(io::Error::other);
    let broker = SessionBroker::new();
    broker.service_ready();
    let (service, helper) = tokio::io::duplex(64 * 1024);
    let (server, server_token, helper_token) = (broker.clone(), token()?, token()?);
    tokio::spawn(async move { server.serve(service, &server_token).await });
    tokio::spawn(async move { serve_helper(helper, &helper_token, ReadyDesktop).await });
    let ready = async {
        while broker.state() != DesktopState::DesktopReady {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LIMIT, ready).await?;
    Ok(broker)
}

fn io_error(op: &'static str) -> impl FnOnce(io::Error) -> VmError {
    move |source| VmError::Io { op, source }
}

impl VmBackend for FakeVmm {
    fn name(&self) -> &'static str {
        "fake-vmm"
    }

    fn supported_os(&self) -> GuestOs {
        GuestOs::Linux
    }

    fn probe(&self, data_dir: &Path) -> HostReadiness {
        probe_host_readiness(data_dir)
    }

    fn prepare<'a, 'b, 'r>(&'a self, spec: &'b VmSpec) -> Pending<'r, Result<VmHandle, VmError>>
    where
        'a: 'r,
        'b: 'r,
        Self: 'r,
    {
        let disk = spec.runtime_dir.join("rootfs.raw");
        let written =
            fs::create_dir_all(&spec.runtime_dir).and_then(|()| fs::write(&disk, "guest disk"));
        let handle = VmHandle {
            vm_id: spec.vm_id.clone(),
            instance_id: Some(format!("instance of {}", spec.vm_id)),
            boot_id: None,
            backend: self.name().to_owned(),
            os: spec.os,
            runtime_dir: spec.runtime_dir.clone(),
            primary_disk_path: disk,
            control_socket_path: spec.runtime_dir.join("vmm.sock"),
            pid: None,
            aux_pid: None,
            pid_start_ticks: None,
            aux_pid_start_ticks: None,
            cede_job_id: None,
            launch_mode: LaunchMode::Unknown,
        };
        Box::pin(async move { written.map_err(io_error("prepare")).map(|()| handle) })
    }

    fn boot<'a, 'b, 'c, 'r>(
        &'a self,
        handle: &'b mut VmHandle,
        _: &'c VmSpec,
    ) -> Pending<'r, Result<(), VmError>>
    where
        'a: 'r,
        'b: 'r,
        'c: 'r,
        Self: 'r,
    {
        Box::pin(async move { self.start(handle).await.map_err(io_error("boot")) })
    }

    fn inspect<'a, 'b, 'r>(
        &'a self,
        handle: &'b VmHandle,
    ) -> Pending<'r, Result<VmRuntimeState, VmError>>
    where
        'a: 'r,
        'b: 'r,
        Self: 'r,
    {
        let state = match handle.pid {
            None => VmRuntimeState::Prepared,
            Some(pid) if pid_matches_live_process(pid, handle.pid_start_ticks) => {
                VmRuntimeState::Running
            }
            Some(_) => VmRuntimeState::Stopped,
        };
        Box::pin(std::future::ready(Ok(state)))
    }

    fn wait<'a, 'b, 'r>(&'a self, _: &'b VmHandle) -> Pending<'r, Result<VmExitStatus, VmError>>
    where
        'a: 'r,
        'b: 'r,
        Self: 'r,
    {
        Box::pin(std::future::ready(Ok(VmExitStatus {
            code: 0,
            clean_shutdown: true,
        })))
    }

    fn screenshot<'a, 'b, 'c, 'r>(
        &'a self,
        _: &'b VmHandle,
        output_path: &'c Path,
    ) -> Pending<'r, Result<(), VmError>>
    where
        'a: 'r,
        'b: 'r,
        'c: 'r,
        Self: 'r,
    {
        let saved = fs::write(output_path, "host frame").map_err(io_error("screendump"));
        Box::pin(std::future::ready(saved))
    }

    fn destroy<'a, 'b, 'r>(&'a self, handle: &'b VmHandle) -> Pending<'r, Result<(), VmError>>
    where
        'a: 'r,
        'b: 'r,
        Self: 'r,
    {
        Box::pin(async move {
            if self.fail_destroy.load(Ordering::Relaxed) {
                return Err(VmError::ControlProtocol("the VMM did not stop".to_owned()));
            }
            self.stop(handle).await.map_err(io_error("destroy"))
        })
    }
}

struct IgnoreShutdown;

impl ShutdownHook for IgnoreShutdown {
    fn shutdown<'a, 'r>(&'a self, _: bool) -> Pending<'r, io::Result<()>>
    where
        'a: 'r,
        Self: 'r,
    {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Starts every program as PID 4242, unless it is `refuse`, and shows one small picture.
struct ReadyDesktop;

impl Desktop for ReadyDesktop {
    fn probe(&self) -> DesktopState {
        DesktopState::DesktopReady
    }

    fn handle<'a, 'r>(&'a self, request: AgentRequest) -> Pending<'r, DesktopReply>
    where
        'a: 'r,
        Self: 'r,
    {
        let reply = if let AgentRequest::GuiLaunch {
            argv, secret_env, ..
        } = request
        {
            let launched = argv != ["refuse"];
            let secrets: Vec<String> = secret_env.0.into_values().collect();
            DesktopReply {
                body: AgentResponse::GuiLaunchReply {
                    pid: launched.then_some(4242),
                    launched,
                    desktop_state: DesktopState::DesktopReady,
                    detail: Some(format!("cannot start with {}", secrets.join(","))),
                },
                png: Vec::new(),
            }
        } else {
            DesktopReply {
                body: AgentResponse::ScreenshotReply {
                    stream_id: 0,
                    width: 640,
                    height: 480,
                    backend: "dxgi".to_owned(),
                    desktop_state: DesktopState::DesktopReady,
                },
                png: b"\x89PNG\r\n\x1a\nguest frame".to_vec(),
            }
        };
        Box::pin(std::future::ready(reply))
    }
}

/// How one `gantry` command ended.
#[derive(Debug)]
pub(crate) struct Finished {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Finished {
    /// The JSON document on stdout. Fails if there is anything else.
    pub(crate) fn json<T: DeserializeOwned>(&self) -> TestResult<T> {
        serde_json::from_slice(self.stdout.as_bytes())
            .map_err(|err| format!("{err} in {self:?}").into())
    }

    /// Checks the exit code, and that stderr says something exactly if it is not 0.
    #[track_caller]
    pub(crate) fn exits(self, code: i32) -> Self {
        assert_eq!(self.code, Some(code), "{self:?}");
        assert_eq!(self.stderr.is_empty(), code == 0, "{self:?}");
        self
    }
}

/// `gantry` in `dir`, without the settings of whoever runs the tests.
pub(crate) fn gantry(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gantry"));
    command
        .current_dir(dir)
        .env_remove("GANTRY_STATE_DIR")
        .env_remove("GANTRY_SOCKET")
        .kill_on_drop(true);
    command
}

pub(crate) async fn finish(command: &mut Command, stdin: &str) -> TestResult<Finished> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        // A command that does not read its input may already be gone.
        let _ = pipe.write_all(stdin.as_bytes()).await;
    }
    let output = timeout(LIMIT, child.wait_with_output()).await??;
    Ok(Finished {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
    })
}

/// A daemon that gives every request the answer that `reply` makes up.
pub(crate) fn stand_in(
    socket: &Path,
    reply: impl Fn(&DaemonRequest) -> DaemonResponse + Send + 'static,
) -> io::Result<()> {
    let listener = UnixListener::bind(socket)?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            if let Ok(request) = read_message(&mut stream, None).await {
                let _ = write_message(&mut stream, &reply(&request)).await;
            }
        }
    });
    Ok(())
}

/// A daemon in this process, on a real socket.
pub(crate) struct Host {
    dir: TempDir,
    pub(crate) vmm: Arc<FakeVmm>,
    server: JoinHandle<()>,
}

impl Host {
    pub(crate) async fn start() -> TestResult<Self> {
        Self::start_with(|_| {}).await
    }

    pub(crate) async fn start_with(configure: impl FnOnce(&mut DaemonConfig)) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let mut config = DaemonConfig::new(dir.path().join("state"));
        // Without the limits that would make the tests depend on how busy this PC is.
        config.admission = AdmissionMode::FallbackHost;
        config.politeness = PolitenessConfig {
            max_cpu_some_avg10: f64::MAX,
            max_io_some_avg10: f64::MAX,
            max_memory_some_avg10: f64::MAX,
            min_free_memory_mib: 0,
        };
        let workspace = dir.path().join("guest/workspace");
        config.guest_workspace = Some(workspace.to_string_lossy().into_owned());
        configure(&mut config);
        let socket = config.state_dir.join("gantryd.sock");
        let vmm = Arc::<FakeVmm>::default();
        let backends = Backends {
            linux_direct: Arc::<FakeVmm>::clone(&vmm),
            qemu_uefi: Arc::<FakeVmm>::clone(&vmm),
        };
        let manager = LeaseManager::open(config, backends, Arc::new(SocketConnector)).await?;
        let server = DaemonServer::bind(&socket, manager).await?;
        Ok(Self {
            dir,
            vmm,
            server: tokio::spawn(server.run()),
        })
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub(crate) fn write(&self, name: &str, content: impl AsRef<[u8]>) -> io::Result<()> {
        let path = self.path(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, content)
    }

    /// `gantry` in the directory of this host, pointed at its daemon.
    pub(crate) fn gantry<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Command {
        let mut command = gantry(self.dir.path());
        command
            .args(args)
            .env("GANTRY_STATE_DIR", self.path("state"));
        command
    }

    /// Runs a command line that has no spaces within an argument.
    pub(crate) async fn run(&self, line: &str) -> TestResult<Finished> {
        finish(&mut self.gantry(line.split_whitespace()), "").await
    }

    /// Runs a spec from stdin.
    pub(crate) async fn run_spec(&self, spec: &Value) -> TestResult<Finished> {
        let mut command = self.gantry(["run", "--spec", "-", "--json"]);
        finish(&mut command, &spec.to_string()).await
    }

    /// Runs a shell command in the guest of a lease.
    pub(crate) async fn exec(
        &self,
        lease: &str,
        options: &str,
        script: &str,
    ) -> TestResult<Finished> {
        let mut command = self.gantry(["exec", "--lease", lease, "--owner", OWNER]);
        command
            .args(options.split_whitespace())
            .args(["--", "/bin/sh", "-c", script])
            .env("API_KEY", "hunter2-canary");
        finish(&mut command, "").await
    }

    /// Creates a lease and returns its ID.
    pub(crate) async fn create(&self, options: &str) -> TestResult<String> {
        self.write("boot.json", boot().to_string())?;
        let line = format!("create --owner {OWNER} --os linux --boot-json boot.json {options}");
        let created: Value = self.run(&format!("{line} --json")).await?.exits(0).json()?;
        let id = created["lease"]["lease_id"].as_str();
        Ok(id.ok_or("no lease ID")?.to_owned())
    }

    /// Waits for the server to end after `gantry daemon stop`.
    pub(crate) async fn stopped(self) -> TestResult {
        Ok(timeout(LIMIT, self.server).await??)
    }

    /// Asks the daemon about a lease without the CLI.
    pub(crate) async fn inspect(&self, lease: &str) -> TestResult<Value> {
        let client = DaemonClient::new(self.path("state/gantryd.sock"));
        let request = DaemonRequest::InspectLease {
            lease_id: lease.to_owned(),
            owner: None,
        };
        Ok(serde_json::to_value(client.request(&request).await?)?)
    }
}

pub(crate) fn boot() -> Value {
    json!({"kind": "linux-direct", "kernel_path": "images/k", "base_rootfs_path": "images/r"})
}

pub(crate) fn spec(steps: Value) -> Value {
    let mut spec = json!({
        "schema": "gantry.run/v1", "owner": OWNER, "os": "linux", "boot": boot(),
        "vcpus": 1, "memory_mib": 64,
    });
    spec["steps"] = steps;
    spec
}

pub(crate) fn sh(script: &str) -> Value {
    json!({"kind": "exec", "argv": ["/bin/sh", "-c", script], "timeout_secs": 30})
}

pub(crate) async fn eventually(
    what: &str,
    mut done: impl FnMut() -> TestResult<bool>,
) -> TestResult {
    let waited = timeout(LIMIT, async {
        while !done()? {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        TestResult::Ok(())
    });
    waited.await.map_err(|_| format!("timed out: {what}"))?
}
