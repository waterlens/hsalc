use std::{fmt::Write as _, time::Duration};

#[cfg(unix)]
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use reqwest::{Method, Response, StatusCode, Url, header};
use serde_json::Value;

const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 1024 * 1024;

/// The bytes and selected metadata returned by a successful controller request.
#[derive(Debug)]
pub struct ApiResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub bytes: Vec<u8>,
}

/// Small, endpoint-agnostic client for the Mihomo controller API.
#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    base: Url,
    secret: Option<String>,
    request_timeout: Duration,
    #[cfg(unix)]
    unix_socket: Option<PathBuf>,
}

impl ApiClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        controller: &str,
        secret: Option<String>,
        request_timeout: Duration,
        connect_timeout: Duration,
        insecure: bool,
        #[cfg(unix)] unix_socket: Option<PathBuf>,
    ) -> Result<Self> {
        let base = Url::parse(controller)
            .with_context(|| format!("invalid controller URL `{controller}`"))?;

        if !matches!(base.scheme(), "http" | "https") {
            bail!(
                "controller URL must use http or https, not `{}`",
                base.scheme()
            );
        }
        if !base.username().is_empty() || base.password().is_some() {
            bail!("controller URL must not contain credentials; use --secret instead");
        }
        if base.host_str().is_none() {
            bail!("controller URL must include a host");
        }
        if base.query().is_some() || base.fragment().is_some() {
            bail!("controller URL must not contain a query string or fragment");
        }

        let mut builder = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .danger_accept_invalid_certs(insecure)
            .user_agent(concat!("hsalc/", env!("CARGO_PKG_VERSION")));

        let loopback = match base.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        if loopback {
            builder = builder.no_proxy();
        }

        #[cfg(unix)]
        if let Some(socket) = &unix_socket {
            builder = builder.unix_socket(socket.clone());
        }

        let http = builder.build().context("failed to create HTTP client")?;
        let secret = secret.filter(|value| !value.is_empty());

        Ok(Self {
            http,
            base,
            secret,
            request_timeout,
            #[cfg(unix)]
            unix_socket,
        })
    }

    /// Percent-encode a dynamic URL path segment.
    pub fn segment(value: &str) -> String {
        urlencoding::encode(value).into_owned()
    }

    pub fn matches_base(&self, candidate: &str) -> bool {
        let Ok(candidate) = Url::parse(candidate) else {
            return false;
        };
        self.base.scheme() == candidate.scheme()
            && self.base.host_str() == candidate.host_str()
            && self.base.port_or_known_default() == candidate.port_or_known_default()
            && self.base.path().trim_end_matches('/') == candidate.path().trim_end_matches('/')
    }

    pub fn matches_managed(
        &self,
        candidate: &str,
        paths: &crate::managed::paths::AppPaths,
    ) -> bool {
        if !self.matches_base(candidate) {
            return false;
        }
        #[cfg(unix)]
        if let Some(socket) = &self.unix_socket {
            return crate::managed::paths::paths_equivalent(socket, &paths.controller_socket());
        }
        #[cfg(not(unix))]
        let _ = paths;
        true
    }

    /// Build a controller URL while retaining any path prefix in --controller.
    pub fn endpoint(&self, path: &str, query: &[(&str, String)]) -> Result<Url> {
        let base = self.base.as_str().trim_end_matches('/');
        let path = path.trim_start_matches('/');
        validate_api_path(path)?;
        let mut url = Url::parse(&format!("{base}/{path}"))
            .with_context(|| format!("invalid controller API path `{path}`"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (name, value) in query {
                pairs.append_pair(name, value);
            }
        }
        Ok(url)
    }

    fn request(
        &self,
        method: Method,
        url: Url,
        timeout: Option<Duration>,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .http
            .request(method, url)
            .header(header::ACCEPT, "application/json");
        if let Some(secret) = &self.secret {
            request = request.bearer_auth(secret);
        }
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        request
    }

    async fn checked_response(
        &self,
        method: Method,
        path: &str,
        response: Response,
    ) -> Result<Response> {
        if response.status().is_success() {
            return Ok(response);
        }

        let status = response.status();
        let safe_path = sanitize_preview(path.trim_start_matches('/'), 256);
        let bytes = match read_limited(response, MAX_ERROR_BYTES, "controller error response").await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                return Err(error.context(format!(
                    "controller returned {status} for {method} /{safe_path}"
                )));
            }
        };
        let detail = controller_error_detail(&bytes);
        bail!("controller returned {status} for {method} /{safe_path}: {detail}");
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<ApiResponse> {
        self.send_with_timeout(method, path, query, body, self.request_timeout)
            .await
    }

    pub async fn send_with_timeout(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<ApiResponse> {
        let url = self.endpoint(path, query)?;
        let mut request = self.request(method.clone(), url.clone(), Some(timeout));
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| {
                format!(
                    "failed to connect to controller at {}",
                    request_target(&url)
                )
            })?;
        let response = self.checked_response(method, path, response).await?;
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = read_limited(response, MAX_RESPONSE_BYTES, "controller response").await?;
        Ok(ApiResponse {
            status,
            content_type,
            bytes,
        })
    }

    pub async fn json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        let response = self.send(method, path, query, body).await?;
        if response.bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.bytes).with_context(|| {
            format!(
                "controller returned invalid JSON for /{}: {}",
                path.trim_start_matches('/'),
                preview(&response.bytes)
            )
        })
    }

    pub async fn json_with_timeout(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
        minimum_timeout: Duration,
    ) -> Result<Value> {
        let timeout = self.request_timeout.max(minimum_timeout);
        let response = self
            .send_with_timeout(method, path, query, body, timeout)
            .await?;
        if response.bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.bytes).with_context(|| {
            format!(
                "controller returned invalid JSON for /{}: {}",
                path.trim_start_matches('/'),
                preview(&response.bytes)
            )
        })
    }

    pub async fn mutate(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Option<Value>> {
        let response = self.send(method, path, query, body).await?;
        if response.bytes.is_empty() {
            return Ok(None);
        }
        let value = serde_json::from_slice(&response.bytes).with_context(|| {
            format!(
                "controller mutation succeeded but returned invalid JSON: {}",
                preview(&response.bytes)
            )
        })?;
        Ok(Some(value))
    }

    /// Start an NDJSON HTTP stream. The caller owns parsing and cancellation.
    pub async fn stream(&self, path: &str, query: &[(&str, String)]) -> Result<Response> {
        let url = self.endpoint(path, query)?;
        let response = tokio::time::timeout(
            self.request_timeout,
            self.request(Method::GET, url.clone(), None).send(),
        )
        .await
        .context("timed out waiting for controller stream headers")?
        .map_err(reqwest::Error::without_url)
        .with_context(|| {
            format!(
                "failed to connect to controller stream at {}",
                request_target(&url)
            )
        })?;
        self.checked_response(Method::GET, path, response).await
    }
}

fn validate_api_path(path: &str) -> Result<()> {
    if path.contains(['?', '#', '\\']) {
        bail!(
            "controller API path must not contain a query string, fragment, or backslash; use --query for parameters"
        );
    }
    for segment in path.split('/') {
        let decoded = urlencoding::decode(segment)
            .context("controller API path contains invalid percent encoding")?;
        if matches!(decoded.as_ref(), "." | "..") {
            bail!("controller API path must not contain dot segments");
        }
        if decoded.contains('\\') {
            bail!("controller API path must not contain encoded backslashes");
        }
    }
    Ok(())
}

async fn read_limited(response: Response, limit: usize, description: &str) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        bail!("{description} exceeds the {limit} byte limit");
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("failed to read {description}"))?;
        if bytes.len().saturating_add(chunk.len()) > limit {
            bail!("{description} exceeds the {limit} byte limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn request_target(url: &Url) -> String {
    let mut safe = url.clone();
    safe.set_query(None);
    safe.set_fragment(None);
    safe.to_string()
}

fn controller_error_detail(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "empty response".to_owned();
    }
    serde_json::from_slice::<Value>(bytes)
        .map_or_else(|_| preview(bytes), |value| json_error_detail(&value))
}

fn json_error_detail(value: &Value) -> String {
    ["message", "error", "detail"]
        .iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .map_or_else(
            || sanitize_preview(&value.to_string(), 512),
            |message| sanitize_preview(message, 512),
        )
}

fn preview(bytes: &[u8]) -> String {
    const LIMIT: usize = 512;
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(LIMIT)]);
    let suffix = if bytes.len() > LIMIT { "…" } else { "" };
    format!("{}{}", sanitize_preview(text.trim(), LIMIT), suffix)
}

fn sanitize_preview(text: &str, limit: usize) -> String {
    let mut safe = String::new();
    for character in text.chars().take(limit) {
        if character.is_control() {
            let _ = write!(safe, "\\u{{{:x}}}", u32::from(character));
        } else {
            safe.push(character);
        }
    }
    if text.chars().count() > limit {
        safe.push('…');
    }
    safe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_preserves_prefix_and_encodes_query() {
        let client = ApiClient::new(
            "http://127.0.0.1:9090/controller/",
            None,
            Duration::from_secs(1),
            Duration::from_secs(1),
            false,
            #[cfg(unix)]
            None,
        )
        .unwrap();
        let url = client
            .endpoint(
                "group/My%20Group/delay",
                &[("url", "https://a/b?c=d".into())],
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:9090/controller/group/My%20Group/delay?url=https%3A%2F%2Fa%2Fb%3Fc%3Dd"
        );
    }

    #[test]
    fn segment_escapes_slashes_and_spaces() {
        assert_eq!(ApiClient::segment("A/B C"), "A%2FB%20C");
    }

    #[test]
    fn useful_json_error_is_extracted() {
        assert_eq!(
            controller_error_detail(br#"{"message":"bad secret"}"#),
            "bad secret"
        );
    }

    #[test]
    fn endpoint_rejects_path_traversal_and_embedded_queries() {
        let client = ApiClient::new(
            "http://127.0.0.1:9090/controller",
            None,
            Duration::from_secs(1),
            Duration::from_secs(1),
            false,
            #[cfg(unix)]
            None,
        )
        .unwrap();
        assert!(client.endpoint("../version", &[]).is_err());
        assert!(client.endpoint("proxies/%2e%2e", &[]).is_err());
        assert!(client.endpoint("version?token=secret", &[]).is_err());
        assert!(client.endpoint(r"..\version", &[]).is_err());
        assert!(client.endpoint(r"%2e%2e%5cversion", &[]).is_err());
    }
}
