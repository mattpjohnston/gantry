//! The Unix socket of the daemon.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::num::NonZeroU16;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gantry_guest_protocol::{AgentRequest, ExecHandle, StreamEvent};
use gantry_vm::{GantryExitCode, LeaseRecord};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};

use crate::guest;
use crate::manager::{LeaseManager, Slot};
use crate::protocol::{DaemonError, DaemonRequest, DaemonResponse, read_message, write_message};

/// How long a caller may take to start its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const REAP_INTERVAL: Duration = Duration::from_secs(5);
/// How long interrupted runs may take to destroy their VMs. A teardown can take about a minute.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(75);
/// How often a TCP forward that carried data restarts the idle timer of its lease.
const KEEPALIVE: Duration = Duration::from_secs(5);

fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Creates `dir` with mode `0700`. If it exists, fails unless only this user can enter it.
pub(crate) fn private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let meta = fs::metadata(dir)?;
    if meta.uid() != own_uid() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{0} must be private to you; run `chmod 700 {0}`",
                dir.display()
            ),
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct DaemonServer {
    manager: Arc<LeaseManager>,
    listener: UnixListener,
    socket: PathBuf,
}

impl DaemonServer {
    /// Listens on `socket` with mode `0600`, in a directory that only this user can enter.
    pub async fn bind(socket: &Path, manager: Arc<LeaseManager>) -> io::Result<Self> {
        private_dir(socket.parent().unwrap_or(Path::new("/")))?;
        if fs::symlink_metadata(socket).is_ok_and(|meta| meta.file_type().is_socket())
            && UnixStream::connect(socket)
                .await
                .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionRefused)
        {
            fs::remove_file(socket)?;
        }
        let listener = UnixListener::bind(socket)?;
        fs::set_permissions(socket, Permissions::from_mode(0o600))?;
        Ok(Self {
            manager,
            listener,
            socket: socket.to_owned(),
        })
    }

    /// Serves requests and reaps leases until [`LeaseManager::request_shutdown`]. Then waits for
    /// requests in progress, whose operations are interrupted.
    pub async fn run(self) {
        let mut tasks = JoinSet::new();
        // Keep the reaper in a JoinSet so dropping `run()` aborts it and releases `state_lock`.
        let mut reaper = JoinSet::new();
        reaper.spawn(reap(Arc::clone(&self.manager)));
        loop {
            tokio::select! {
                biased;
                () = self.manager.shutdown.wait() => break,
                Some(done) = reaper.join_next() => {
                    match done {
                        Ok(()) if self.manager.shutdown.is_set() => break,
                        Ok(()) => eprintln!("gantryd: reaper exited unexpectedly; restarting"),
                        Err(err) => eprintln!("gantryd: reaper task panicked: {err}; restarting"),
                    }
                    reaper.spawn(reap(Arc::clone(&self.manager)));
                }
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        tasks.spawn(serve(Arc::clone(&self.manager), stream));
                    }
                    Err(err) => {
                        eprintln!("gantryd: accept: {err}");
                        sleep(Duration::from_millis(100)).await;
                    }
                },
                Some(done) = tasks.join_next() => {
                    if let Err(err) = done {
                        eprintln!("gantryd: connection task failed: {err}");
                    }
                }
            }
        }
        // New callers fail at once instead of waiting in the backlog.
        drop(self.listener);
        let _ = fs::remove_file(&self.socket);
        let drained = async {
            while let Some(done) = reaper.join_next().await {
                if let Err(err) = done {
                    eprintln!("gantryd: reaper task failed during shutdown: {err}");
                }
            }
            while let Some(done) = tasks.join_next().await {
                if let Err(err) = done {
                    eprintln!("gantryd: connection task failed during shutdown: {err}");
                }
            }
        };
        if timeout(SHUTDOWN_GRACE, drained).await.is_err() {
            eprintln!("gantryd: gave up on unfinished requests; the next start cleans up");
        }
    }
}

async fn reap(manager: Arc<LeaseManager>) {
    let mut tick = interval(REAP_INTERVAL);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            () = manager.shutdown.wait() => return,
            _ = tick.tick() => {}
        }
        if let Err(err) = manager.sweep().await {
            eprintln!("gantryd: reaping leases: {err}");
        }
    }
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `fut` in its own task so a panic unwinds cleanly without crashing the daemon,
/// while aborting the task if this future is cancelled (e.g., on server abort/shutdown timeout).
pub(crate) async fn spawn_contained<T: Send + 'static>(
    fut: impl Future<Output = T> + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let mut task = AbortOnDrop(tokio::spawn(fut));
    (&mut task.0).await
}

async fn serve(manager: Arc<LeaseManager>, mut stream: UnixStream) {
    let response = match read_request(&mut stream).await {
        Ok(DaemonRequest::TcpForward {
            lease_id,
            owner,
            guest_port,
        }) => {
            let opened = spawn_contained({
                let manager = Arc::clone(&manager);
                async move { manager.open_forward(&lease_id, &owner, guest_port).await }
            })
            .await;
            match opened {
                Ok(Ok((slot, lease, guest))) => {
                    if write_message(&mut stream, &DaemonResponse::TcpForwardReady)
                        .await
                        .is_ok()
                    {
                        // The caller sees the connection close, whatever the reason.
                        let _ = relay(&manager, &lease, &slot, guest, stream).await;
                    }
                    return;
                }
                Ok(Err(err)) => DaemonResponse::Error(err),
                Err(err) => {
                    eprintln!("gantryd: tcp_forward task panicked: {err}");
                    DaemonResponse::Error(DaemonError::undetermined(
                        "internal error while handling request",
                    ))
                }
            }
        }
        Ok(request) => match spawn_contained({
            let manager = Arc::clone(&manager);
            async move { manager.handle(request).await }
        })
        .await
        {
            Ok(response) => response,
            Err(err) => {
                eprintln!("gantryd: request task panicked: {err}");
                DaemonResponse::Error(DaemonError::undetermined(
                    "internal error while handling request",
                ))
            }
        },
        Err(err) => DaemonResponse::Error(err),
    };
    if let Err(err) = write_message(&mut stream, &response).await
        && err.kind() == io::ErrorKind::FileTooLarge
    {
        let err = DaemonError::undetermined("the response is over the message size limit");
        let _ = write_message(&mut stream, &DaemonResponse::Error(err)).await;
    }
}

/// Checks who is asking before reading anything.
async fn read_request(stream: &mut UnixStream) -> Result<DaemonRequest, DaemonError> {
    if stream.peer_cred()?.uid() != own_uid() {
        let message = "gantryd serves only the user who started it";
        return Err(DaemonError::new(GantryExitCode::PolicyDenied, message));
    }
    read_message(stream, Some(REQUEST_TIMEOUT))
        .await
        .map_err(|err| DaemonError::usage(format!("invalid request: {err}")))
}

impl LeaseManager {
    /// Opens a stream to a guest port. Other operations can use the lease while it is open.
    async fn open_forward(
        &self,
        lease_id: &str,
        owner: &str,
        port: NonZeroU16,
    ) -> Result<(Arc<Slot>, LeaseRecord, ExecHandle), DaemonError> {
        let (held, client) = self.acquire(lease_id, owner).await?;
        let opened = guest::open(&client, AgentRequest::TcpForwardStart { port });
        let (_, stream) = self.bounded(&held, opened).await?;
        Ok((held.slot, held.lease, stream))
    }
}

/// Copies bytes both ways until the guest closes the stream, the caller is gone, or the lease ends.
///
/// Once the caller has finished sending, the guest gets that end of input and can still reply. The
/// stream closes if it then sends nothing for `half_closed_timeout`.
async fn relay(
    manager: &LeaseManager,
    lease: &LeaseRecord,
    slot: &Slot,
    guest: ExecHandle,
    stream: UnixStream,
) -> io::Result<()> {
    let ExecHandle {
        mut output,
        mut input,
    } = guest;
    let (mut from_caller, mut to_caller) = stream.into_split();
    let active = AtomicBool::new(false);
    let (activity_tx, mut activity_rx) = watch::channel(());
    let upload = async {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let len = from_caller.read(&mut buffer).await?;
            if len == 0 {
                let _ = input.close().await;
                return Ok::<_, io::Error>(());
            }
            let mut rest = &buffer[..len];
            while !rest.is_empty() {
                let Ok(sent) = input.send(rest).await else {
                    // The guest has closed the stream. Deliver what it sent before that.
                    return Ok(());
                };
                rest = &rest[sent..];
            }
            active.store(true, Ordering::Relaxed);
        }
    };
    let download = async {
        while let Ok(StreamEvent::Data(frame)) = output.recv().await {
            to_caller.write_all(&frame.payload).await?;
            active.store(true, Ordering::Relaxed);
            activity_tx.send_replace(());
        }
        Ok(())
    };
    let copy = async {
        tokio::pin!(download);
        tokio::select! {
            result = &mut download => return result,
            result = upload => result?,
        }
        let silent = async {
            activity_rx.mark_unchanged();
            let timer = sleep(manager.config.half_closed_timeout);
            tokio::pin!(timer);
            loop {
                tokio::select! {
                    biased;
                    changed = activity_rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        timer
                            .as_mut()
                            .reset(Instant::now() + manager.config.half_closed_timeout);
                    }
                    () = &mut timer => return,
                }
            }
        };
        tokio::select! {
            result = download => result,
            () = silent => Ok(()),
        }
    };
    let keep_alive = async {
        loop {
            sleep(KEEPALIVE).await;
            if active.swap(false, Ordering::Relaxed) {
                let _ = manager.renew(lease, |_| {}).await;
            }
        }
    };
    tokio::select! {
        result = copy => result,
        () = keep_alive => Ok(()),
        () = slot.stop.wait() => Ok(()),
        () = manager.shutdown.wait() => Ok(()),
    }
}
