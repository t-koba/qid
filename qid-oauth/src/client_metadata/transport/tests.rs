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
