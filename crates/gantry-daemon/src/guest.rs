//! Host side of the guest agent.

use std::time::Duration;

use async_trait::async_trait;
use gantry_guest_protocol::{
    AgentRequest, AgentResponse, AsyncIo, CloudHypervisorVsockTransport, DesktopState, GuestClient,
    GuestTransport, PROTOCOL_VERSION, ProtocolError, VirtioSerialHostTransport,
};
use gantry_vm::LeaseRecord;

const AGENT_VSOCK_PORT: u32 = 52000;
/// How long the agent may take to answer a request that needs no work.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Opens connections to the guest agent of a VM.
#[async_trait]
pub trait GuestConnector: Send + Sync {
    /// Opens a new connection. The daemon keeps one per VM and sends `Ping` first on each.
    async fn connect(&self, lease: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError>;
}

/// Connects through the sockets that the Cloud Hypervisor and QEMU drivers create.
#[derive(Debug, Clone, Copy, Default)]
pub struct SocketConnector;

#[async_trait]
impl GuestConnector for SocketConnector {
    async fn connect(&self, lease: &LeaseRecord) -> Result<Box<dyn AsyncIo>, ProtocolError> {
        let timeout = CALL_TIMEOUT;
        if lease.backend == "cloud-hypervisor" {
            let transport = CloudHypervisorVsockTransport {
                socket_path: lease.runtime_dir.join("vsock.sock"),
                port: AGENT_VSOCK_PORT,
                timeout,
            };
            return transport.connect().await;
        }
        let transport = VirtioSerialHostTransport {
            socket_path: lease.runtime_dir.join("agent.sock"),
            timeout,
        };
        transport.connect().await
    }
}

/// Connects once and waits for `Ready`. Each attempt needs a new client: see
/// `AgentServer::serve_persistent`.
pub(crate) async fn handshake(
    connector: &dyn GuestConnector,
    lease: &LeaseRecord,
) -> Result<(GuestClient, DesktopState), ProtocolError> {
    let client = GuestClient::new(connector.connect(lease).await?);
    match client.call(AgentRequest::Ping, CALL_TIMEOUT).await?.body {
        AgentResponse::Ready {
            protocol_version: PROTOCOL_VERSION,
            desktop_state,
            ..
        } => Ok((client, desktop_state)),
        AgentResponse::Ready {
            protocol_version, ..
        } => Err(ProtocolError::Version(protocol_version)),
        _ => Err(ProtocolError::Invalid),
    }
}
