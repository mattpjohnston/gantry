use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, num::NonZeroU16};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretEnv(pub BTreeMap<String, String>);

impl SecretEnv {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopState {
    Booting,
    ServiceReady,
    UserLoggedOn,
    DesktopReady,
    DesktopLocked,
    SecureDesktopActive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecSession {
    Headless,
    Interactive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolErrorCode {
    DesktopLocked,
    SecureDesktopActive,
    Unsupported,
    QuotaExceeded,
    PermissionDenied,
    Timeout,
    InvalidRequest,
    NotFound,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotFormat {
    Png,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    Ping,
    ExecStart {
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        secret_env: SecretEnv,
        timeout_ms: u64,
        session: ExecSession,
        max_output_bytes: u64,
    },
    /// Cancels an exec, copy, screenshot or TCP forward stream.
    ExecCancel {
        stream_id: u32,
    },
    CopyInStart {
        dest_path: String,
        max_bytes: u64,
    },
    CopyOutStart {
        src_path: String,
        max_bytes: u64,
    },
    CopyDone {
        stream_id: u32,
        bytes_transferred: u64,
    },
    DesktopStateQuery,
    GuiLaunch {
        argv: Vec<String>,
        cwd: Option<String>,
        env: BTreeMap<String, String>,
        /// Left out when empty. Version 1 agents built before this field reject it.
        #[serde(default, skip_serializing_if = "SecretEnv::is_empty")]
        secret_env: SecretEnv,
        wait_ms: u64,
    },
    ScreenshotRequest {
        format: ScreenshotFormat,
    },
    /// The guest connects only to 127.0.0.1 on this port.
    TcpForwardStart {
        port: NonZeroU16,
    },
    ShutdownRequest {
        force: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentResponse {
    Ready {
        protocol_version: u8,
        os: String,
        arch: String,
        agent_version: String,
        desktop_state: DesktopState,
        capabilities: Vec<String>,
    },
    ExecStarted {
        stream_id: u32,
        initial_window: u32,
    },
    ExecExit {
        stream_id: u32,
        code: Option<i32>,
        signal: Option<i32>,
        timed_out: bool,
        truncated: bool,
    },
    CopyAccepted {
        stream_id: u32,
        initial_window: u32,
    },
    CopyDone {
        stream_id: u32,
        bytes_transferred: u64,
    },
    DesktopStateReply {
        state: DesktopState,
        detail: Option<String>,
        active_user: Option<String>,
    },
    GuiLaunchReply {
        pid: Option<u32>,
        launched: bool,
        desktop_state: DesktopState,
        detail: Option<String>,
    },
    /// Raw PNG bytes follow in windowed `CopyData` frames until `StreamClose`.
    ScreenshotReply {
        stream_id: u32,
        width: u32,
        height: u32,
        backend: String,
        desktop_state: DesktopState,
    },
    TcpForwardStarted {
        stream_id: u32,
        initial_window: u32,
    },
    ShutdownReply {
        accepted: bool,
    },
    ErrorReply {
        code: ProtocolErrorCode,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    pub body: AgentRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    pub body: AgentResponse,
}
