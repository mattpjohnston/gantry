use std::fmt;

use url::Url;

use crate::error::ScaleSetError;

/// Scope of a GitHub Actions runner scale set target URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubScope {
    /// Repository scope (`https://github.com/<owner>/<repo>`), works on both personal accounts and organizations.
    Repository { owner: String, repo: String },
    /// Organization scope (`https://github.com/<org>`).
    Organization { org: String },
    /// Enterprise scope (`https://github.com/enterprises/<enterprise>`).
    Enterprise { enterprise: String },
}

/// Validated GitHub target URL for registering and polling a runner scale set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubConfigUrl {
    raw: Url,
    scope: GitHubScope,
    is_hosted: bool,
}

impl GitHubConfigUrl {
    /// Parses a repository, organization, or enterprise GitHub URL.
    pub fn parse(input: &str) -> Result<Self, ScaleSetError> {
        let trimmed = input.trim().trim_end_matches('/');
        let parsed = Url::parse(trimmed).map_err(|source| ScaleSetError::InvalidConfigUrl {
            url: input.to_owned(),
            reason: source.to_string(),
        })?;

        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(ScaleSetError::InvalidConfigUrl {
                url: input.to_owned(),
                reason: "URL scheme must be http or https".to_owned(),
            });
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| ScaleSetError::InvalidConfigUrl {
                url: input.to_owned(),
                reason: "URL must include a host".to_owned(),
            })?;

        let segments: Vec<&str> = parsed
            .path()
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        let scope = match segments.as_slice() {
            [org] => GitHubScope::Organization {
                org: (*org).to_owned(),
            },
            [first, second] if first.eq_ignore_ascii_case("enterprises") => {
                GitHubScope::Enterprise {
                    enterprise: (*second).to_owned(),
                }
            }
            [owner, repo] => GitHubScope::Repository {
                owner: (*owner).to_owned(),
                repo: (*repo).to_owned(),
            },
            _ => {
                return Err(ScaleSetError::InvalidConfigUrl {
                    url: input.to_owned(),
                    reason: "URL must point to an enterprise, organization, or repository"
                        .to_owned(),
                });
            }
        };

        let is_hosted = is_hosted_github_host(host);

        Ok(Self {
            raw: parsed,
            scope,
            is_hosted,
        })
    }

    /// Parses an `owner/repo` shorthand into a `github.com` repository target.
    pub fn from_repo_slug(slug: &str) -> Result<Self, ScaleSetError> {
        let parts: Vec<&str> = slug.trim().split('/').collect();
        match parts.as_slice() {
            [owner, repo]
                if !owner.is_empty()
                    && !repo.is_empty()
                    && owner
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    && repo.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'
                    }) =>
            {
                Self::parse(&format!("https://github.com/{owner}/{repo}"))
            }
            _ => Err(ScaleSetError::InvalidConfigUrl {
                url: slug.to_owned(),
                reason: "expected repository slug in 'owner/repo' format".to_owned(),
            }),
        }
    }

    /// Returns the parsed scope.
    pub fn scope(&self) -> &GitHubScope {
        &self.scope
    }

    /// Returns the normalized configuration URL string sent during runner registration.
    pub fn as_str(&self) -> &str {
        self.raw.as_str()
    }

    /// Returns true if this points to GitHub.com (rather than GHES).
    pub fn is_hosted(&self) -> bool {
        self.is_hosted
    }

    /// Builds the GitHub REST API URL for a given API path (e.g. `/repos/o/r/actions/runners/registration-token`).
    pub fn api_url(
        &self,
        path: &str,
        api_base_override: Option<&Url>,
    ) -> Result<Url, ScaleSetError> {
        let normalized_path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };

        if let Some(override_base) = api_base_override {
            let mut out = override_base.clone();
            let prefix = override_base.path().trim_end_matches('/');
            out.set_path(&format!("{prefix}{normalized_path}"));
            return Ok(out);
        }

        let mut out = self.raw.clone();
        out.set_query(None);
        out.set_fragment(None);

        if self.is_hosted {
            let host = self.raw.host_str().unwrap_or("github.com");
            let api_host = if host.eq_ignore_ascii_case("www.github.com") {
                "api.github.com".to_owned()
            } else {
                format!("api.{host}")
            };
            out.set_host(Some(&api_host))
                .map_err(|source| ScaleSetError::InvalidConfigUrl {
                    url: self.raw.to_string(),
                    reason: source.to_string(),
                })?;
            out.set_path(&normalized_path);
        } else {
            out.set_path(&format!("/api/v3{normalized_path}"));
        }

        Ok(out)
    }

    /// Returns the GitHub REST path used to mint a short-lived registration token.
    pub fn registration_token_path(&self) -> String {
        match &self.scope {
            GitHubScope::Repository { owner, repo } => {
                format!("/repos/{owner}/{repo}/actions/runners/registration-token")
            }
            GitHubScope::Organization { org } => {
                format!("/orgs/{org}/actions/runners/registration-token")
            }
            GitHubScope::Enterprise { enterprise } => {
                format!("/enterprises/{enterprise}/actions/runners/registration-token")
            }
        }
    }
}

impl fmt::Display for GitHubConfigUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_hosted_github_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("github.com")
        || host.eq_ignore_ascii_case("www.github.com")
        || host.eq_ignore_ascii_case("github.localhost")
        || host.to_ascii_lowercase().ends_with(".ghe.com")
}
