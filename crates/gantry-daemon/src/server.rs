//! The Unix socket of the daemon.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use gantry_vm::GantryExitCode;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};

use crate::manager::LeaseManager;
use crate::protocol::{DaemonError, DaemonRequest, DaemonResponse, read_message, write_message};

/// How long a caller may take to start its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const REAP_INTERVAL: Duration = Duration::from_secs(5);
/// How long interrupted runs may take to destroy their VMs. A teardown can take about a minute.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(75);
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
        tasks.spawn(reap(Arc::clone(&self.manager)));
        loop {
            tokio::select! {
                biased;
                () = self.manager.shutdown.wait() => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        tasks.spawn(serve(Arc::clone(&self.manager), stream));
                    }
                    Err(err) => {
                        eprintln!("gantryd: accept: {err}");
                        sleep(Duration::from_millis(100)).await;
                    }
                },
                Some(_) = tasks.join_next() => {}
            }
        }
        // New callers fail at once instead of waiting in the backlog.
        drop(self.listener);
        let _ = fs::remove_file(&self.socket);
        let drained = async { while tasks.join_next().await.is_some() {} };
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

async fn serve(manager: Arc<LeaseManager>, mut stream: UnixStream) {
    let response = match read_request(&mut stream).await {
        Ok(request) => manager.handle(request).await,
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
