use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use reqwest::{Client, StatusCode, Url, dns, header::ACCEPT};

use super::{
    MetadataError::{self, Invalid, Transient},
    PublicCodeClient, valid_identifier, validate_public_code_client,
};

/// Operator configuration for one exact metadata document. Never derive these
/// settings from an authorization request or from the metadata itself.
///
/// Select the source by exact ID, then call `source.fetch(requested_id).await`
/// on Tokio. Each call makes at most one unauthenticated GET, with normal TLS
/// certificate and hostname verification. No DNS, proxies, redirects, retries
/// or cache. The operator owns pin rotation, egress controls and freshness:
/// address filtering cannot establish the actual route or detect local NAT.
pub struct MetadataSource<'a> {
    /// HTTPS domain URL, already in reqwest's serialized form (including path).
    pub client_id: &'a str,
    /// Public unicast destination. The URL determines the port and TLS name.
    pub address: IpAddr,
    /// Nonzero total request timeout, including reading the response body.
    pub timeout: Duration,
    /// Nonzero maximum response body size in bytes, excluding headers.
    pub max_bytes: usize,
}

impl MetadataSource<'_> {
    /// Return only validated public code metadata. See [`MetadataError`] for
    /// discovery outcomes; errors retain no request or response data.
    pub async fn fetch(&self, requested_id: &str) -> Result<PublicCodeClient, MetadataError> {
        let (actual, body) = download(self.request(requested_id)?, self.max_bytes).await?;
        validate_public_code_client(requested_id, actual.as_str(), &body)
    }

    fn request(&self, id: &str) -> Result<reqwest::RequestBuilder, MetadataError> {
        if id != self.client_id
            || !valid_identifier(id)
            || !public_unicast(self.address)
            || self.max_bytes == 0
            || self.timeout.is_zero()
            || Instant::now().checked_add(self.timeout).is_none()
        {
            return Err(Invalid);
        }
        let url = Url::parse(id).map_err(|_| Invalid)?;
        if url.as_str() != id {
            return Err(Invalid);
        }
        let domain = url.domain().ok_or(Invalid)?;
        let client = pinned_client(domain, self.address, self.timeout)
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

// IANA IPv4/IPv6 Special-Purpose Address Registries (RFC 6890), including
// globally reachable special assignments. Admit IPv6 only in the currently
// allocated global unicast space (2000::/3). Revisit on registry changes.
fn public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224.., ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 31, 196, _]
                | [192, 52, 193, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [192, 175, 48, _]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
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
        let mut source = MetadataSource {
            client_id: "https://rp.example:8443/id?x=1",
            address: "1.1.1.1".parse().unwrap(),
            timeout: Duration::from_secs(2),
            max_bytes: 1024,
        };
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
        source.address = "::1".parse().unwrap();
        assert!(source.request(source.client_id).is_err());
        source.address = "2606:4700:4700::1111".parse().unwrap();
        assert!(source.request(source.client_id).is_ok());
        source.timeout = Duration::ZERO;
        assert!(source.request(source.client_id).is_err());
        source.timeout = Duration::from_secs(1);
        source.max_bytes = 0;
        assert!(source.request(source.client_id).is_err());
    }

    #[test]
    fn rejects_special_pins() {
        for ip in [
            "0.1.2.3",
            "10.0.0.1",
            "100.127.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.31.0.1",
            "192.0.0.9",
            "192.0.2.1",
            "192.31.196.1",
            "192.52.193.1",
            "192.88.99.1",
            "192.168.0.1",
            "192.175.48.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "64:ff9b::1",
            "100:0:0:1::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002::1",
            "2620:4f:8000::1",
            "3fff:fff::1",
            "5f00::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!public_unicast(ip.parse().unwrap()), "{ip}");
        }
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
}
