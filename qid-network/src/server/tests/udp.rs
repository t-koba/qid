use super::access::{TEST_SECRET, signed_access_request};
use super::accounting::{signed_accounting_request, signed_coa_request};
use super::*;

#[tokio::test]
async fn unsupported_coa_and_disconnect_nak_with_error_cause_and_context() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cases = [
        (RadiusCode::CoARequest, RadiusCode::CoANAK, true),
        (
            RadiusCode::DisconnectRequest,
            RadiusCode::DisconnectNAK,
            false,
        ),
    ];

    for (request_code, response_code, include_state) in cases {
        for include_message_authenticator in [false, true] {
            let mut attributes = vec![RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"first proxy",
            }];
            if include_state {
                attributes.push(RadiusAttribute {
                    kind: attrs::STATE,
                    value: b"opaque state",
                });
            }
            attributes.push(RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"second proxy",
            });
            let request =
                signed_coa_request(request_code, attributes, include_message_authenticator)
                    .unwrap();
            let (request_packet, _) = parse_radius_packet_with_wire(&request).unwrap();
            let request_authenticator = request_packet.authenticator;

            handle_radius_coa_request(&server, peer_addr, request, TEST_SECRET)
                .await
                .unwrap();

            let mut response_buffer = [0u8; RADIUS_MAX_PACKET_LEN];
            let (response_len, _) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                peer.recv_from(&mut response_buffer),
            )
            .await
            .expect("CoA NAK response should arrive within one second")
            .unwrap();
            let (response, response_wire) =
                parse_radius_packet_with_wire(&response_buffer[..response_len]).unwrap();
            assert_eq!(response.code, response_code);
            assert_eq!(response.identifier, 7);
            assert_eq!(
                response.authenticator,
                radius_authenticator(TEST_SECRET, response_wire, &request_authenticator)
            );
            assert_eq!(
                response
                    .attributes
                    .iter()
                    .filter(|attribute| attribute.kind == attrs::ERROR_CAUSE)
                    .map(|attribute| attribute.value)
                    .collect::<Vec<_>>(),
                [406u32.to_be_bytes().as_slice()]
            );
            assert_eq!(
                response
                    .attributes
                    .iter()
                    .filter(|attribute| {
                        attribute.kind == attrs::PROXY_STATE
                            || (include_state && attribute.kind == attrs::STATE)
                    })
                    .map(|attribute| (attribute.kind, attribute.value))
                    .collect::<Vec<_>>(),
                if include_state {
                    vec![
                        (attrs::PROXY_STATE, b"first proxy".as_slice()),
                        (attrs::STATE, b"opaque state".as_slice()),
                        (attrs::PROXY_STATE, b"second proxy".as_slice()),
                    ]
                } else {
                    vec![
                        (attrs::PROXY_STATE, b"first proxy".as_slice()),
                        (attrs::PROXY_STATE, b"second proxy".as_slice()),
                    ]
                }
            );
        }
    }

    for corrupt_message_authenticator in [false, true] {
        let mut invalid = signed_coa_request(
            RadiusCode::CoARequest,
            vec![RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            }],
            true,
        )
        .unwrap();
        if corrupt_message_authenticator {
            let authenticator_offset = invalid.len() - 16;
            invalid[authenticator_offset] ^= 1;
        } else {
            invalid[4] ^= 1;
        }
        assert!(
            handle_radius_coa_request(&server, peer_addr, invalid, TEST_SECRET)
                .await
                .is_err()
        );
        let mut response_buffer = [0u8; RADIUS_MAX_PACKET_LEN];
        assert!(peer.try_recv(&mut response_buffer).is_err());
    }
}

#[tokio::test]
async fn udp_shutdown_drains_authorization_and_accounting() {
    use tokio::{net::UdpSocket, sync::Notify};

    #[derive(Default)]
    struct Gate {
        entered: Notify,
        release: Notify,
    }
    impl AccountingLineSink for Gate {
        fn record(&self, _: String) -> Pin<Box<dyn Future<Output = QidResult<()>> + Send + '_>> {
            Box::pin(async {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }
    }

    for (request, expected) in [
        (
            signed_access_request(None).unwrap(),
            RadiusCode::AccessReject,
        ),
        (
            signed_accounting_request(7, vec![]).unwrap(),
            RadiusCode::AccountingResponse,
        ),
    ] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(socket.local_addr().unwrap()).await.unwrap();
        let gate = Arc::new(Gate::default());
        let handler = gate.clone();
        let (stop, shutdown) = oneshot::channel();
        let listener = async move {
            if expected == RadiusCode::AccountingResponse {
                run_radius_accounting_server_with_socket(
                    socket,
                    TEST_SECRET.to_vec(),
                    handler,
                    shutdown,
                )
                .await
            } else {
                let authorize: RadiusAccessAuthorizer = Arc::new(move |_, _, _| {
                    let gate = handler.clone();
                    Box::pin(async move {
                        gate.entered.notify_one();
                        gate.release.notified().await;
                        unconfigured_access_decision().await
                    })
                });
                run_radius_server_with_socket(socket, TEST_SECRET.to_vec(), authorize, shutdown)
                    .await
            }
        };
        tokio::pin!(listener);
        client.send(&request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = &mut listener => panic!("listener exited early"),
                _ = gate.entered.notified() => {}
            }
            stop.send(()).unwrap();
            // Poll shutdown before releasing the handler, without a timing race.
            tokio::select! {
                biased;
                _ = &mut listener => panic!("listener detached its handler"),
                _ = std::future::ready(()) => {}
            }
            gate.release.notify_one();
            listener.await.unwrap();
            let mut response = [0; RADIUS_MAX_PACKET_LEN];
            let n = client.recv(&mut response).await.unwrap();
            assert_eq!(
                parse_radius_packet_with_wire(&response[..n])
                    .unwrap()
                    .0
                    .code,
                expected
            );
        })
        .await
        .unwrap();
    }
}
