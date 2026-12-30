use std::fmt;
use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use url::Url;

use crate::config::GitHubConfigUrl;
use crate::error::{ScaleSetError, redact_url};
use crate::types::{
    JitRunnerConfig, JobAssigned, JobAvailable, JobCompleted, JobStarted, RunnerGroup,
    RunnerScaleSet, RunnerScaleSetMessage, RunnerScaleSetSession, RunnerScaleSetStatistic,
};

const API_VERSION: &str = "6.0-preview";
const DEFAULT_USER_AGENT: &str = concat!("gantry-scaleset/", env!("CARGO_PKG_VERSION"));
const MESSAGE_POLL_TIMEOUT: Duration = Duration::from_secs(120);
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);
const ADMIN_TOKEN_DEFAULT_TTL: Duration = Duration::from_mins(10);

/// Authentication strategy for talking to the GitHub REST API.
#[derive(Clone)]
pub enum ScaleSetAuth {
    /// Classic PAT (`repo` scope) or Fine-Grained PAT (`Administration: Read & Write`).
    PersonalAccessToken(String),
}

impl fmt::Debug for ScaleSetAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PersonalAccessToken(_) => f
                .debug_tuple("PersonalAccessToken")
                .field(&"[REDACTED]")
                .finish(),
        }
    }
}

/// Exchanged Actions Service admin connection token & base URL.
#[derive(Clone)]
pub struct ActionsAdminConnection {
    pub url: Url,
    pub token: String,
    pub expires_at: Instant,
}

impl fmt::Debug for ActionsAdminConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionsAdminConnection")
            .field("url", &redact_url(&self.url))
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Read-only connectivity probe result for a target repository, org, or enterprise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScaleSetProbe {
    pub target: String,
    pub actions_service_host: String,
    pub default_runner_group_id: Option<u64>,
    pub runner_groups: Vec<RunnerGroup>,
    pub scale_sets: Vec<RunnerScaleSet>,
}

/// Async client for the GitHub Actions Runner Scale Set protocol.
pub struct ScaleSetClient {
    config_url: GitHubConfigUrl,
    auth: ScaleSetAuth,
    api_base_override: Option<Url>,
    http: reqwest::Client,
    admin_conn: Mutex<Option<ActionsAdminConnection>>,
}

impl fmt::Debug for ScaleSetClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScaleSetClient")
            .field("config_url", &self.config_url)
            .field("auth", &self.auth)
            .field(
                "api_base_override",
                &self.api_base_override.as_ref().map(redact_url),
            )
            .finish_non_exhaustive()
    }
}

impl ScaleSetClient {
    /// Creates a new scale-set client targeting `config_url`.
    pub fn new(config_url: GitHubConfigUrl, auth: ScaleSetAuth) -> Result<Self, ScaleSetError> {
        Self::with_api_base(config_url, auth, None)
    }

    /// Creates a client with an optional GitHub REST API base override (for tests or proxies).
    pub fn with_api_base(
        config_url: GitHubConfigUrl,
        auth: ScaleSetAuth,
        api_base_override: Option<Url>,
    ) -> Result<Self, ScaleSetError> {
        match &auth {
            ScaleSetAuth::PersonalAccessToken(token) if token.trim().is_empty() => {
                return Err(ScaleSetError::InvalidAuth(
                    "personal access token must not be empty".to_owned(),
                ));
            }
            ScaleSetAuth::PersonalAccessToken(_) => {}
        }

        let http = reqwest::Client::builder()
            .timeout(MESSAGE_POLL_TIMEOUT)
            .user_agent(DEFAULT_USER_AGENT)
            .build()
            .map_err(|source| ScaleSetError::Transport {
                endpoint: config_url.to_string(),
                source: source.without_url(),
            })?;

        Ok(Self {
            config_url,
            auth,
            api_base_override,
            http,
            admin_conn: Mutex::new(None),
        })
    }

    /// Returns the configured target URL.
    pub fn config_url(&self) -> &GitHubConfigUrl {
        &self.config_url
    }

    /// Performs a read-only probe against GitHub's Scale Set admin API without creating resources.
    pub async fn probe_connectivity(&self) -> Result<ScaleSetProbe, ScaleSetError> {
        let admin = self.ensure_admin_connection().await?;
        let actions_service_host = admin.url.host_str().unwrap_or("unknown").to_owned();
        let runner_groups = self.list_runner_groups().await?;
        let scale_sets = self.list_scale_sets().await?;
        let default_runner_group_id = runner_groups.iter().find(|g| g.is_default).map(|g| g.id);

        Ok(ScaleSetProbe {
            target: self.config_url.to_string(),
            actions_service_host,
            default_runner_group_id,
            runner_groups,
            scale_sets,
        })
    }

    /// Lists runner groups visible to the target scope.
    pub async fn list_runner_groups(&self) -> Result<Vec<RunnerGroup>, ScaleSetError> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            value: Vec<RunnerGroup>,
        }
        let resp: Resp = self
            .actions_json_request(
                reqwest::Method::GET,
                "_apis/runtime/runnergroups",
                None::<&()>,
            )
            .await?;
        Ok(resp.value)
    }

    /// Lists existing runner scale sets on the target scope.
    pub async fn list_scale_sets(&self) -> Result<Vec<RunnerScaleSet>, ScaleSetError> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            value: Vec<RunnerScaleSet>,
        }
        let resp: Resp = self
            .actions_json_request(
                reqwest::Method::GET,
                "_apis/runtime/runnerscalesets",
                None::<&()>,
            )
            .await?;
        Ok(resp.value)
    }

    /// Creates a new runner scale set.
    pub async fn create_scale_set(
        &self,
        scale_set: &RunnerScaleSet,
    ) -> Result<RunnerScaleSet, ScaleSetError> {
        self.actions_json_request(
            reqwest::Method::POST,
            "_apis/runtime/runnerscalesets",
            Some(scale_set),
        )
        .await
    }

    /// Deletes a runner scale set by numeric ID.
    pub async fn delete_scale_set(&self, scale_set_id: u64) -> Result<(), ScaleSetError> {
        let path = format!("_apis/runtime/runnerscalesets/{scale_set_id}");
        self.actions_empty_request(reqwest::Method::DELETE, &path)
            .await
    }

    /// Opens a long-poll message session for `scale_set_id`.
    pub async fn create_session(
        &self,
        scale_set_id: u64,
        owner_name: &str,
    ) -> Result<RunnerScaleSetSession, ScaleSetError> {
        #[derive(Serialize)]
        struct Body<'a> {
            #[serde(rename = "ownerName")]
            owner_name: &'a str,
        }
        let path = format!("_apis/runtime/runnerscalesets/{scale_set_id}/sessions");
        self.actions_json_request(reqwest::Method::POST, &path, Some(&Body { owner_name }))
            .await
    }

    /// Refreshes an active message session's queue token without tearing down the session.
    pub async fn refresh_session(
        &self,
        scale_set_id: u64,
        session_id: uuid::Uuid,
    ) -> Result<RunnerScaleSetSession, ScaleSetError> {
        let path = format!("_apis/runtime/runnerscalesets/{scale_set_id}/sessions/{session_id}");
        self.actions_json_request(reqwest::Method::PATCH, &path, Option::<&()>::None)
            .await
    }

    /// Closes an active message session.
    pub async fn delete_session(
        &self,
        scale_set_id: u64,
        session_id: uuid::Uuid,
    ) -> Result<(), ScaleSetError> {
        let path = format!("_apis/runtime/runnerscalesets/{scale_set_id}/sessions/{session_id}");
        self.actions_empty_request(reqwest::Method::DELETE, &path)
            .await
    }

    /// Long-polls for the next batch of scale-set messages, advertising `max_capacity`.
    ///
    /// Returns `Ok(None)` when the broker replies `202 Accepted` (no messages during the poll window).
    pub async fn get_message(
        &self,
        session: &RunnerScaleSetSession,
        last_message_id: Option<u64>,
        max_capacity: u32,
    ) -> Result<Option<RunnerScaleSetMessage>, ScaleSetError> {
        let mut url = Url::parse(&session.message_queue_url).map_err(|source| {
            ScaleSetError::InvalidResponse {
                endpoint: "messageQueueUrl".to_owned(),
                reason: source.to_string(),
            }
        })?;
        if let Some(id) = last_message_id {
            url.query_pairs_mut()
                .append_pair("lastMessageId", &id.to_string());
        }

        let endpoint = redact_url(&url);
        let resp = self
            .http
            .get(url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", session.message_queue_access_token),
            )
            .header(ACCEPT, "application/json; api-version=6.0-preview")
            .header("X-ScaleSetMaxCapacity", max_capacity.to_string())
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;

        let status = resp.status();
        if status == reqwest::StatusCode::ACCEPTED {
            return Ok(None);
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;

        if !status.is_success() {
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }

        if bytes.is_empty() {
            return Ok(None);
        }

        parse_scale_set_message_at(&bytes, &endpoint).map(Some)
    }

    /// Acknowledges and deletes a processed message from the session queue.
    pub async fn delete_message(
        &self,
        session: &RunnerScaleSetSession,
        message_id: u64,
    ) -> Result<(), ScaleSetError> {
        let mut url = Url::parse(&session.message_queue_url).map_err(|source| {
            ScaleSetError::InvalidResponse {
                endpoint: "messageQueueUrl".to_owned(),
                reason: source.to_string(),
            }
        })?;
        let base_path = url.path().trim_end_matches('/').to_owned();
        url.set_path(&format!("{base_path}/{message_id}"));

        let endpoint = redact_url(&url);
        let resp = self
            .http
            .delete(url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", session.message_queue_access_token),
            )
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;

        let status = resp.status();
        if !status.is_success() {
            let bytes = resp.bytes().await.unwrap_or_default();
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }
        Ok(())
    }

    /// Explicitly acquires specific `JobAvailable` request IDs using the active
    /// message session's queue bearer token (matching GitHub's `actions/scaleset` client).
    pub async fn acquire_jobs(
        &self,
        session: &RunnerScaleSetSession,
        scale_set_id: u64,
        request_ids: &[i64],
    ) -> Result<Vec<i64>, ScaleSetError> {
        #[derive(Deserialize)]
        struct Resp {
            #[serde(default)]
            value: Vec<i64>,
        }
        let admin = self.ensure_admin_connection().await?;
        let path = format!("_apis/runtime/runnerscalesets/{scale_set_id}/acquirejobs");
        let url = build_actions_url(&admin.url, &path);
        let endpoint = redact_url(&url);

        let resp = self
            .http
            .post(url)
            .headers(actions_headers(&session.message_queue_access_token)?)
            .json(&request_ids)
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;
        if !status.is_success() {
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }
        let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        let parsed: Resp = serde_json::from_slice(stripped)
            .map_err(|source| ScaleSetError::Decode { endpoint, source })?;
        Ok(parsed.value)
    }

    /// Mints a single-use Just-In-Time runner config for an ephemeral VM.
    pub async fn generate_jit_config(
        &self,
        scale_set_id: u64,
        runner_name: &str,
        work_folder: &str,
    ) -> Result<JitRunnerConfig, ScaleSetError> {
        #[derive(Serialize)]
        struct Body<'a> {
            name: &'a str,
            #[serde(rename = "workFolder")]
            work_folder: &'a str,
        }
        let path = format!("_apis/runtime/runnerscalesets/{scale_set_id}/generatejitconfig");
        self.actions_json_request(
            reqwest::Method::POST,
            &path,
            Some(&Body {
                name: runner_name,
                work_folder,
            }),
        )
        .await
    }

    /// Fetches or refreshes the Actions Service admin JWT via GitHub's two-step bootstrap.
    pub async fn ensure_admin_connection(&self) -> Result<ActionsAdminConnection, ScaleSetError> {
        {
            let guard = self.admin_conn.lock().await;
            if let Some(existing) = guard.as_ref()
                && Instant::now() + TOKEN_REFRESH_MARGIN < existing.expires_at
            {
                return Ok(existing.clone());
            }
        }

        let reg_token = self.fetch_registration_token().await?;
        let conn = self.exchange_admin_connection(&reg_token).await?;

        let mut guard = self.admin_conn.lock().await;
        *guard = Some(conn.clone());
        Ok(conn)
    }

    async fn fetch_registration_token(&self) -> Result<String, ScaleSetError> {
        #[derive(Deserialize)]
        struct RegTokenResp {
            token: String,
        }

        let path = self.config_url.registration_token_path();
        let url = self
            .config_url
            .api_url(&path, self.api_base_override.as_ref())?;
        let endpoint = redact_url(&url);

        let auth_header = match &self.auth {
            ScaleSetAuth::PersonalAccessToken(token) => format!("Bearer {token}"),
        };

        let resp = self
            .http
            .post(url)
            .header(AUTHORIZATION, auth_header)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;

        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;
        if !status.is_success() {
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }

        let parsed: RegTokenResp =
            serde_json::from_slice(&bytes).map_err(|source| ScaleSetError::Decode {
                endpoint: endpoint.clone(),
                source,
            })?;
        if parsed.token.is_empty() {
            return Err(ScaleSetError::InvalidResponse {
                endpoint,
                reason: "empty registration token".to_owned(),
            });
        }
        Ok(parsed.token)
    }

    async fn exchange_admin_connection(
        &self,
        reg_token: &str,
    ) -> Result<ActionsAdminConnection, ScaleSetError> {
        #[derive(Serialize)]
        struct Body<'a> {
            url: &'a str,
            runner_event: &'static str,
        }
        #[derive(Deserialize)]
        struct Resp {
            url: String,
            token: String,
        }

        let url = self.config_url.api_url(
            "/actions/runner-registration",
            self.api_base_override.as_ref(),
        )?;
        let endpoint = redact_url(&url);

        let resp = self
            .http
            .post(url)
            .header(AUTHORIZATION, format!("RemoteAuth {reg_token}"))
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .json(&Body {
                url: self.config_url.as_str(),
                runner_event: "register",
            })
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;

        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;
        if !status.is_success() {
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }

        let parsed: Resp =
            serde_json::from_slice(&bytes).map_err(|source| ScaleSetError::Decode {
                endpoint: endpoint.clone(),
                source,
            })?;
        let admin_url =
            Url::parse(&parsed.url).map_err(|source| ScaleSetError::InvalidResponse {
                endpoint: endpoint.clone(),
                reason: format!("invalid Actions service URL: {source}"),
            })?;
        if parsed.token.is_empty() {
            return Err(ScaleSetError::InvalidResponse {
                endpoint,
                reason: "empty Actions service admin token".to_owned(),
            });
        }

        Ok(ActionsAdminConnection {
            url: admin_url,
            token: parsed.token,
            expires_at: Instant::now() + ADMIN_TOKEN_DEFAULT_TTL,
        })
    }

    async fn actions_json_request<B, R>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<R, ScaleSetError>
    where
        B: Serialize + Sync,
        R: for<'de> Deserialize<'de>,
    {
        let admin = self.ensure_admin_connection().await?;
        let url = build_actions_url(&admin.url, path);
        let endpoint = redact_url(&url);

        let mut req = self
            .http
            .request(method, url)
            .headers(actions_headers(&admin.token)?);
        if let Some(payload) = body {
            req = req.json(payload);
        }

        let resp = req
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;

        if !status.is_success() {
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }

        let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
        serde_json::from_slice(stripped)
            .map_err(|source| ScaleSetError::Decode { endpoint, source })
    }

    async fn actions_empty_request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<(), ScaleSetError> {
        let admin = self.ensure_admin_connection().await?;
        let url = build_actions_url(&admin.url, path);
        let endpoint = redact_url(&url);

        let resp = self
            .http
            .request(method, url)
            .headers(actions_headers(&admin.token)?)
            .send()
            .await
            .map_err(|source| ScaleSetError::Transport {
                endpoint: endpoint.clone(),
                source: source.without_url(),
            })?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = resp.bytes().await.unwrap_or_default();
            return Err(ScaleSetError::HttpStatus {
                endpoint,
                status: status.as_u16(),
                body: truncate_error_body(&bytes),
            });
        }
        Ok(())
    }
}

fn truncate_error_body(bytes: &[u8]) -> String {
    const MAX_LEN: usize = 512;
    let raw = String::from_utf8_lossy(bytes);
    if raw.len() <= MAX_LEN {
        raw.into_owned()
    } else {
        let mut cut = MAX_LEN;
        while !raw.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...[truncated]", &raw[..cut])
    }
}

fn actions_headers(token: &str) -> Result<HeaderMap, ScaleSetError> {
    let mut headers = HeaderMap::new();
    let auth = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|source| ScaleSetError::InvalidAuth(source.to_string()))?;
    headers.insert(AUTHORIZATION, auth);
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
    Ok(headers)
}

fn build_actions_url(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    let prefix = base.path().trim_end_matches('/');
    let suffix = path.trim_start_matches('/');
    url.set_path(&format!("{prefix}/{suffix}"));
    url.query_pairs_mut()
        .append_pair("api-version", API_VERSION);
    url
}

/// Decodes a `GetMessage` long-poll JSON envelope (tolerating an optional UTF-8 BOM).
///
/// Uses a fixed redacted endpoint label (`"messageQueueUrl"`) in decode errors so callers cannot
/// accidentally leak raw queue URLs or signatures into diagnostics.
pub fn parse_scale_set_message(bytes: &[u8]) -> Result<RunnerScaleSetMessage, ScaleSetError> {
    parse_scale_set_message_at(bytes, "messageQueueUrl")
}

fn parse_scale_set_message_at(
    bytes: &[u8],
    endpoint: &str,
) -> Result<RunnerScaleSetMessage, ScaleSetError> {
    #[derive(Deserialize)]
    struct RawEnvelope {
        #[serde(rename = "messageId")]
        message_id: u64,
        #[serde(default)]
        body: String,
        #[serde(default)]
        statistics: Option<RunnerScaleSetStatistic>,
    }

    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let envelope: RawEnvelope =
        serde_json::from_slice(stripped).map_err(|source| ScaleSetError::Decode {
            endpoint: endpoint.to_owned(),
            source,
        })?;

    let mut jobs_available = Vec::new();
    let mut jobs_assigned = Vec::new();
    let mut jobs_started = Vec::new();
    let mut jobs_completed = Vec::new();

    if !envelope.body.trim().is_empty() {
        let items: Vec<serde_json::Value> =
            serde_json::from_str(&envelope.body).map_err(|source| ScaleSetError::Decode {
                endpoint: endpoint.to_owned(),
                source,
            })?;

        for item in items {
            let msg_type = item
                .get("messageType")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            match msg_type {
                "JobAvailable" => {
                    let parsed: JobAvailable =
                        serde_json::from_value(item).map_err(|source| ScaleSetError::Decode {
                            endpoint: endpoint.to_owned(),
                            source,
                        })?;
                    jobs_available.push(parsed);
                }
                "JobAssigned" => {
                    let parsed: JobAssigned =
                        serde_json::from_value(item).map_err(|source| ScaleSetError::Decode {
                            endpoint: endpoint.to_owned(),
                            source,
                        })?;
                    jobs_assigned.push(parsed);
                }
                "JobStarted" => {
                    let parsed: JobStarted =
                        serde_json::from_value(item).map_err(|source| ScaleSetError::Decode {
                            endpoint: endpoint.to_owned(),
                            source,
                        })?;
                    jobs_started.push(parsed);
                }
                "JobCompleted" => {
                    let parsed: JobCompleted =
                        serde_json::from_value(item).map_err(|source| ScaleSetError::Decode {
                            endpoint: endpoint.to_owned(),
                            source,
                        })?;
                    jobs_completed.push(parsed);
                }
                _ => {}
            }
        }
    }

    Ok(RunnerScaleSetMessage {
        message_id: envelope.message_id,
        statistics: envelope.statistics,
        jobs_available,
        jobs_assigned,
        jobs_started,
        jobs_completed,
    })
}
