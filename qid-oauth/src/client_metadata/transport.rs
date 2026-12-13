use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use qid_core::{
    config::{CimdBoundaryConfig, CimdClientConfig},
    oauth::cimd,
};
use reqwest::{Client, StatusCode, Url, dns, header::ACCEPT};

use super::{
    MetadataError::{self, Invalid, Transient},
    PublicCodeClient, validate_public_code_client,
};

/// Operator configuration for one metadata document. Never derive these
/// settings from an authorization request or from the metadata itself.
///
/// Select the source by exact ID (pinned address) or by realm boundary
/// (resolve-and-pin at fetch time), then call
/// `source.fetch(requested_id).await` on Tokio. Each call makes at most one
/// unauthenticated GET, with normal TLS certificate and hostname verification.
/// No proxies, redirects, retries or cache. The operator owns pin rotation,
/// egress/DNS trust and freshness: address filtering cannot establish the
/// actual route or detect local NAT.
///
/// Boundary sources carry mode `Resolve`: at fetch time the host (and explicit
/// port, defaulting to 443) is resolved with Tokio, every resolved address
/// must be public unicast, the connection is pinned to the first resolved
/// address, and TLS uses the URL host exactly as pinned sources do.
/// Resolution and retrieval share one `timeout` deadline from fetch start.
pub struct MetadataSource<'a> {
    /// HTTPS domain URL, already in reqwest's serialized form (including path).
    pub client_id: &'a str,
    /// Pinned destination. `Some` pins to the configured address; `None`
    /// resolves the URL host at fetch time and pins the first public result.
    pub address: Option<IpAddr>,
    /// Nonzero total request timeout, including reading the response body.
    pub timeout: Duration,
    /// Nonzero maximum response body size in bytes, excluding headers.
    pub max_bytes: usize,
}

impl<'a> From<&'a CimdClientConfig> for MetadataSource<'a> {
    fn from(policy: &'a CimdClientConfig) -> Self {
        Self {
            client_id: &policy.client_id,
            address: Some(policy.address),
            timeout: policy.timeout(),
            max_bytes: policy.max_bytes,
        }
    }
}

impl<'a> MetadataSource<'a> {
    /// Boundary source for one admitted identifier: resolve-and-pin at fetch.
    pub fn boundary(client_id: &'a str, boundary: &'a CimdBoundaryConfig) -> Self {
        Self {
            client_id,
            address: None,
            timeout: boundary.timeout(),
            max_bytes: boundary.max_bytes,
        }
    }

    /// Whether this source resolves the URL host at fetch time.
    pub fn is_resolve(&self) -> bool {
        self.address.is_none()
    }

    /// Return only validated public code metadata. See [`MetadataError`] for
    /// discovery outcomes; errors retain no request or response data.
    pub async fn fetch(&self, requested_id: &str) -> Result<PublicCodeClient, MetadataError> {
        if self.address.is_some() {
            let (actual, body) = download(self.request(requested_id)?, self.max_bytes).await?;
            return validate_public_code_client(requested_id, actual.as_str(), &body);
        }
        // Resolve mode: resolve after the test fixture path in the resolver,
        // so tests stay offline. Every step fails closed: `Invalid` for
        // policy, DNS and address failures, `Transient` when the shared
        // deadline expires before a conclusion is reached.
        if requested_id != self.client_id {
            return Err(Invalid);
        }
        let url = cimd::identifier(requested_id).ok_or(Invalid)?;
        let domain = url.domain().ok_or(Invalid)?.to_owned();
        if domain.parse::<IpAddr>().is_ok() {
            return Err(Invalid);
        }
        if self.max_bytes == 0 || self.timeout.is_zero() {
            return Err(Invalid);
        }
        // One deadline for resolution plus retrieval, so slow DNS cannot
        // extend the fetch beyond `timeout` before retrieval gets its share.
        let deadline = Instant::now().checked_add(self.timeout).ok_or(Invalid)?;
        // Byte-exact round trip, as pinned sources enforce via `source_url`.
        if url.as_str() != requested_id {
            return Err(Invalid);
        }
        let port = url.port_or_known_default().ok_or(Invalid)?;
        let domain_for_lookup = domain.clone();
        let (host, first, _) = resolve_pinned(&domain, port, deadline, async move {
            tokio::net::lookup_host((domain_for_lookup.as_str(), port))
                .await
                .map(|addrs| addrs.collect::<Vec<_>>())
        })
        .await?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(MetadataError::Transient)?;
        let client = pinned_client(&host, first, remaining)
            .https_only(true)
            .build()
            .map_err(|_| Invalid)?;
        let (actual, body) = download(client.get(url).timeout(remaining), self.max_bytes).await?;
        validate_public_code_client(requested_id, actual.as_str(), &body)
    }

    pub(super) fn request(&self, id: &str) -> Result<reqwest::RequestBuilder, MetadataError> {
        if id != self.client_id {
            return Err(Invalid);
        }
        if let Some(address) = self.address {
            let url = cimd::source_url(id, address, self.timeout, self.max_bytes).ok_or(Invalid)?;
            let domain = url.domain().ok_or(Invalid)?;
            let client = pinned_client(domain, address, self.timeout)
                .https_only(true)
                .build()
                .map_err(|_| Invalid)?;
            return Ok(client.get(url));
        }
        let url = cimd::identifier(id).ok_or(Invalid)?;
        let domain = url.domain().ok_or(Invalid)?;
        if domain.parse::<IpAddr>().is_ok() {
            return Err(Invalid);
        }
        if self.max_bytes == 0
            || self.timeout.is_zero()
            || Instant::now().checked_add(self.timeout).is_none()
        {
            return Err(Invalid);
        }
        if url.as_str() != id {
            return Err(Invalid);
        }
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .timeout(self.timeout)
            .https_only(true)
            .build()
            .map_err(|_| Invalid)?;
        Ok(client.get(url))
    }
}

// Fail closed even if the HTTP stack asks for a name outside the override.
struct NoDns;
impl dns::Resolve for NoDns {
    fn resolve(&self, _: dns::Name) -> dns::Resolving {
        Box::pin(async { Err(Invalid.into()) })
    }
}

/// Boundary resolve-and-pin decision: wait at most until `deadline` for
/// `resolver`, require every resolved address to be public unicast, and pin
/// the first one. Deadline exhaustion fails with `Transient` (no conclusion
/// was reached, so callers may retry); DNS errors, empty answers and any
/// non-public address fail closed with `Invalid`. The returned port is the
/// URL port the lookup was issued for, so callers pin the request target the
/// decision was made for.
async fn resolve_pinned<F>(
    host: &str,
    port: u16,
    deadline: Instant,
    resolver: F,
) -> Result<(String, IpAddr, u16), MetadataError>
where
    F: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(MetadataError::Transient)?;
    // Deadline exhaustion reached no conclusion about the metadata, so it
    // is transient (callers may retry), unlike forbidden resolved addresses
    // or malformed policy below, which stay Invalid.
    let resolved = tokio::time::timeout(remaining, resolver)
        .await
        .map_err(|_| MetadataError::Transient)?
        .map_err(|_| Invalid)?;
    if resolved.is_empty() || resolved.iter().any(|addr| !cimd::public_unicast(addr.ip())) {
        return Err(Invalid);
    }
    Ok((host.to_owned(), resolved[0].ip(), port))
}

fn pinned_client(domain: &str, address: IpAddr, timeout: Duration) -> reqwest::ClientBuilder {
    Client::builder()
        .dns_resolver(Arc::new(NoDns))
        .resolve(domain, (address, 0).into())
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .timeout(timeout)
}

// With redirects disabled and decompression off, failures during send or
// streaming (including timeouts and premature EOF) mean an incomplete exchange.
fn exchange_error(error: reqwest::Error) -> MetadataError {
    if error.is_builder() || error.is_redirect() {
        Invalid
    } else {
        Transient
    }
}

async fn download(
    request: reqwest::RequestBuilder,
    limit: usize,
) -> Result<(Url, Vec<u8>), MetadataError> {
    let mut response = request
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(exchange_error)?;
    let status = response.status();
    if status.is_server_error()
        || matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
        )
    {
        return Err(Transient);
    }
    if status != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > limit as u64)
    {
        return Err(Invalid);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(exchange_error)? {
        if chunk.len() > limit - body.len() {
            return Err(Invalid);
        }
        body.extend_from_slice(&chunk);
    }
    Ok((response.url().clone(), body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[test]
    fn exact_configured_domain_only() {
        let policy = CimdClientConfig {
            client_id: "https://rp.example:8443/id?x=1".into(),
            address: "1.1.1.1".parse().unwrap(),
            timeout_seconds: 2,
            max_bytes: 1024,
            resource: "https://api.example/pay".into(),
            allowed_scopes: vec!["read".into()],
        };
        let mut source = MetadataSource::from(&policy);
        assert_eq!(source.timeout, Duration::from_secs(2));
        assert_eq!(source.max_bytes, 1024);
        assert!(source.request(source.client_id).is_ok());
        assert_eq!(
            source.request("https://rp.example:8443/id").err(),
            Some(Invalid)
        );
        for id in [
            "http://rp.example/id",
            "https://rp.example/",
            "https://rp.example:443/id",
            "https://RP.example/id",
            "https://user@rp.example/id",
            "https://8.8.8.8/id",
            "https://[2606:4700:4700::1111]/id",
        ] {
            source.client_id = id;
            assert!(source.request(id).is_err(), "{id}");
        }
        source.client_id = "https://rp.example/id";
        source.address = Some("::1".parse().unwrap());
        assert!(source.request(source.client_id).is_err());
        source.address = Some("2606:4700:4700::1111".parse().unwrap());
        assert!(source.request(source.client_id).is_ok());
        source.timeout = Duration::ZERO;
        assert!(source.request(source.client_id).is_err());
        source.timeout = Duration::from_secs(1);
        source.max_bytes = 0;
        assert!(source.request(source.client_id).is_err());
    }

    // Exercise the private HTTP exchange on loopback; public requests are HTTPS only.
    #[tokio::test]
    async fn bounded_exchange() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let client = pinned_client("rp.invalid", addr.ip(), Duration::from_secs(3)).build()?;
        let url = format!("http://rp.invalid:{}/id", addr.port());
        let chunks = "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n";
        for (reply, limit, expected) in [
            (chunks, 2, None),
            (chunks, 1, Some(Invalid)),
            ("200 OK\r\nContent-Length: 3\r\n\r\n{}", 3, Some(Transient)),
            ("200 OK\r\nContent-Length: 3\r\n\r\n{}", 2, Some(Invalid)),
            ("408 Request Timeout\r\n\r\n", 2, Some(Transient)),
            ("429 Too Many Requests\r\n\r\n", 2, Some(Transient)),
            ("503 Unavailable\r\n\r\n", 2, Some(Transient)),
            ("404 Not Found\r\n\r\n", 2, Some(Invalid)),
            ("206 Partial Content\r\n\r\n{}", 2, Some(Invalid)),
            ("302 Found\r\nLocation: /other\r\n\r\n", 2, Some(Invalid)),
        ] {
            let serve = async {
                let (mut stream, _) = listener.accept().await?;
                let mut lines = BufReader::new(&mut stream).lines();
                let mut accept = false;
                while let Some(line) = lines.next_line().await? {
                    if line.is_empty() {
                        break;
                    }
                    accept |= line.eq_ignore_ascii_case("accept: application/json");
                }
                assert!(accept);
                stream
                    .write_all(format!("HTTP/1.1 {reply}").as_bytes())
                    .await
            };
            let (sent, result) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(serve, download(client.get(&url), limit))
            })
            .await?;
            sent?;
            assert_eq!(result.as_ref().err().copied(), expected, "{reply}");
            if let Ok((actual, body)) = result {
                assert_eq!(actual.as_str(), url);
                assert_eq!(body, b"{}");
            }
        }
        Ok(())
    }

    fn sock(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse::<IpAddr>().unwrap(), port)
    }

    async fn ready(addrs: Vec<SocketAddr>) -> std::io::Result<Vec<SocketAddr>> {
        Ok(addrs)
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[tokio::test]
    async fn boundary_pin_rejects_mixed_answers() {
        let result = resolve_pinned(
            "client.example.com",
            443,
            deadline(),
            ready(vec![sock("8.8.8.8", 443), sock("10.0.0.1", 443)]),
        )
        .await;
        assert_eq!(result.err(), Some(Invalid));
    }

    #[tokio::test]
    async fn boundary_pin_rejects_all_private() {
        let result = resolve_pinned(
            "client.example.com",
            443,
            deadline(),
            ready(vec![sock("10.0.0.1", 443), sock("192.168.0.1", 443)]),
        )
        .await;
        assert_eq!(result.err(), Some(Invalid));
    }

    #[tokio::test]
    async fn boundary_pin_rejects_empty_answer() {
        let result = resolve_pinned("client.example.com", 443, deadline(), ready(vec![])).await;
        assert_eq!(result.err(), Some(Invalid));
    }

    #[tokio::test]
    async fn boundary_pin_pins_first_public() {
        let (host, ip, port) = resolve_pinned(
            "client.example.com",
            443,
            deadline(),
            ready(vec![sock("8.8.8.8", 443), sock("1.1.1.1", 443)]),
        )
        .await
        .unwrap();
        assert_eq!(host, "client.example.com");
        assert_eq!(ip, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(port, 443);
    }

    #[tokio::test]
    async fn boundary_pin_honors_explicit_port() {
        for (id, expected) in [
            ("https://client.example.com/doc", 443),
            ("https://client.example.com:8443/doc", 8443),
        ] {
            let url = cimd::identifier(id).unwrap();
            let port = url.port_or_known_default().unwrap();
            assert_eq!(port, expected);
            let (host, ip, decided) = resolve_pinned(
                url.domain().unwrap(),
                port,
                deadline(),
                ready(vec![sock("8.8.8.8", expected)]),
            )
            .await
            .unwrap();
            assert_eq!(host, url.domain().unwrap());
            assert_eq!(ip, "8.8.8.8".parse::<IpAddr>().unwrap());
            assert_eq!(decided, expected);
        }
    }

    #[tokio::test]
    async fn boundary_pin_respects_deadline() {
        let start = Instant::now();
        let result = resolve_pinned(
            "client.example.com",
            443,
            start + Duration::from_millis(50),
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok::<Vec<SocketAddr>, std::io::Error>(vec![sock("8.8.8.8", 443)])
            },
        )
        .await;
        assert_eq!(result.err(), Some(MetadataError::Transient));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "elapsed: {:?}",
            start.elapsed()
        );
    }
}
