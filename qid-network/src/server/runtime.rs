use super::access::*;
use super::accounting::*;
use super::coa::*;
use super::*;

/// Start a RADIUS authentication UDP server. The server runs until
/// the supplied `shutdown` future resolves.
pub async fn run_radius_server(
    bind_addr: std::net::SocketAddr,
    shared_secret: Vec<u8>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS bind failed: {e}"),
        })?;
    run_radius_server_with_socket(
        socket,
        shared_secret,
        Arc::new(|_, _, _| Box::pin(unconfigured_access_decision())),
        shutdown,
    )
    .await
}

pub async fn run_radius_server_with_socket(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    authorizer: RadiusAccessAuthorizer,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    run_radius_server_with_socket_and_cache_config(
        socket,
        shared_secret,
        authorizer,
        RadiusUdpDuplicateCacheConfig::default(),
        shutdown,
    )
    .await
}

/// Serve one realm's UDP RADIUS authentication with its configured response cache.
pub async fn run_radius_server_with_socket_and_cache_config(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    authorizer: RadiusAccessAuthorizer,
    cache_config: RadiusUdpDuplicateCacheConfig,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let cache = Arc::new(RadiusUdpDuplicateCache::new(cache_config)?);
    serve_udp(
        socket,
        DATAGRAM_BUFFER_LEN,
        shutdown,
        |socket, peer, packet| {
            let secret = shared_secret.clone();
            let authorizer = authorizer.clone();
            let cache = cache.clone();
            async move {
                if packet.len() == DATAGRAM_BUFFER_LEN {
                    return;
                }
                let key = DuplicateRequestKey::new(peer, &packet);
                if let Ok(response) = cache
                    .get_or_insert_with(
                        key,
                        handle_radius_access_request_bytes_with_authorizer(
                            &packet,
                            &secret,
                            RadiusAccessRequestContext::Udp(peer),
                            authorizer.as_ref(),
                        ),
                    )
                    .await
                {
                    let _ = socket.send_to(&response, peer).await;
                }
            }
        },
    )
    .await;
    Ok(())
}

pub(super) async fn serve_udp<Fut>(
    socket: tokio::net::UdpSocket,
    buffer_len: usize,
    mut shutdown: oneshot::Receiver<()>,
    handle: impl Fn(Arc<tokio::net::UdpSocket>, SocketAddr, Vec<u8>) -> Fut,
) where
    Fut: Future<Output = ()> + Send + 'static,
{
    let socket = Arc::new(socket);
    let mut buffer = vec![0; buffer_len];
    let mut handlers = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = handlers.join_next(), if !handlers.is_empty() => {},
            received = socket.recv_from(&mut buffer) => {
                if let Ok((size, peer)) = received {
                    handlers.spawn(handle(socket.clone(), peer, buffer[..size].to_vec()));
                }
            }
        }
    }
    while handlers.join_next().await.is_some() {}
}

/// Start a RADIUS accounting UDP server.  Accepts Accounting-Request
/// packets and responds with Accounting-Response after authenticator
/// validation.
pub async fn run_radius_accounting_server(
    bind_addr: std::net::SocketAddr,
    shared_secret: Vec<u8>,
    sink: Arc<dyn AccountingLineSink>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS accounting bind failed: {e}"),
        })?;
    run_radius_accounting_server_with_socket(socket, shared_secret, sink, shutdown).await
}

pub async fn run_radius_accounting_server_with_socket(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    sink: Arc<dyn AccountingLineSink>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    serve_udp(
        socket,
        RADIUS_MAX_PACKET_LEN,
        shutdown,
        |socket, peer, packet| {
            let secret = shared_secret.clone();
            let sink = sink.clone();
            async move {
                let _ =
                    handle_radius_accounting_request(&socket, peer, packet, &secret, sink).await;
            }
        },
    )
    .await;
    Ok(())
}

/// Start the opt-in RADIUS CoA / Disconnect UDP listener (RFC 5176).
/// Authenticated requests receive NAK with Error-Cause 406 because qid does
/// not apply NAS session changes; this listener is not dynamic authorization.
pub async fn run_radius_coa_server(
    bind_addr: std::net::SocketAddr,
    shared_secret: Vec<u8>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| QidError::Internal {
            message: format!("RADIUS CoA bind failed: {e}"),
        })?;
    run_radius_coa_server_with_socket(socket, shared_secret, shutdown).await
}

pub async fn run_radius_coa_server_with_socket(
    socket: tokio::net::UdpSocket,
    shared_secret: Vec<u8>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> QidResult<()> {
    serve_udp(
        socket,
        RADIUS_MAX_PACKET_LEN,
        shutdown,
        |socket, peer, packet| {
            let secret = shared_secret.clone();
            async move {
                let _ = handle_radius_coa_request(&socket, peer, packet, &secret).await;
            }
        },
    )
    .await;
    Ok(())
}
