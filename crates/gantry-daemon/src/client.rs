//! Client side of `gantry.daemon/v1`.

use std::path::PathBuf;

use tokio::net::UnixStream;

use crate::protocol::{DaemonError, DaemonRequest, DaemonResponse, read_message, write_message};

/// Opens a new connection for each request.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket: PathBuf,
}

impl DaemonClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    /// Sends a request and waits for its response, however long that takes. Returns
    /// [`DaemonResponse::Error`] as `Err`.
    pub async fn request(&self, request: &DaemonRequest) -> Result<DaemonResponse, DaemonError> {
        self.exchange(request).await.map(|(response, _)| response)
    }

    async fn exchange(
        &self,
        request: &DaemonRequest,
    ) -> Result<(DaemonResponse, UnixStream), DaemonError> {
        let mut stream = UnixStream::connect(&self.socket).await.map_err(|err| {
            DaemonError::infra(format!(
                "connect to gantryd at {}: {err}",
                self.socket.display()
            ))
        })?;
        write_message(&mut stream, request).await?;
        // The daemon may have carried out a request whose response is lost.
        match read_message(&mut stream, None).await {
            Ok(DaemonResponse::Error(err)) => Err(err),
            Ok(response) => Ok((response, stream)),
            Err(err) => Err(DaemonError::undetermined(format!(
                "no response from gantryd: {err}"
            ))),
        }
    }
}
