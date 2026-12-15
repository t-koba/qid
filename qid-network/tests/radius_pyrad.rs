use qid_core::error::QidError;
use qid_network::{
    RadiusCode, attrs,
    server::{self, RadiusAccessDecision, RadiusAccessRequest},
};
use std::{io, time::Duration};
use tokio::{net::UdpSocket, process::Command, time::timeout};

const SECRET: &str = "synthetic-radius-fixture-secret";

#[derive(Default)]
struct VecSink(Vec<u8>);

impl std::io::Write for VecSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
#[ignore = "Linux CI installs the pinned pyrad client before running this test"]
async fn independent_pyrad_client() -> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port().to_string();
    let client = async {
        let status = Command::new("python3")
            .args(["-E", "-c", include_str!("radius/client.py"), &port, SECRET])
            .kill_on_drop(true)
            .status()
            .await?;
        assert!(status.success(), "pyrad fixture exited with {status}");
        Ok(())
    };
    timeout(Duration::from_secs(15), async {
        tokio::try_join!(serve_fixture(&socket), client)
    })
    .await??;
    Ok(())
}

async fn serve_fixture(socket: &UdpSocket) -> io::Result<()> {
    use RadiusCode::*;
    let mut buf = [0; 4096];
    for (code, accepted) in [
        (AccessRequest, true),
        (AccessRequest, false),
        (AccessRequest, true),
        (AccessRequest, true),
        (AccountingRequest, true),
        (AccountingRequest, false),
        (CoARequest, true),
        (CoARequest, true),
        (DisconnectRequest, true),
        (DisconnectRequest, true),
    ] {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let request = &buf[..len];
        assert_eq!(request.first(), Some(&code.as_byte()));
        let request = request.to_vec();
        let secret = SECRET.as_bytes();
        let result = match code {
            AccessRequest => {
                server::handle_radius_access_request_with_authorizer(
                    socket,
                    peer,
                    request,
                    secret,
                    &|context, name, request| {
                        assert_eq!(
                            context,
                            qid_network::server::RadiusAccessRequestContext::Udp(peer)
                        );
                        assert_eq!(name, "radius-fixture");
                        let RadiusAccessRequest::Legacy(request) = request else {
                            panic!("expected legacy UDP request");
                        };
                        match request.identifier {
                            1 => RadiusAccessDecision::Accept {
                                reply_message: "fixture accepted".into(),
                                session_timeout_seconds: None,
                            },
                            3 => RadiusAccessDecision::Reject {
                                reply_message: "fixture rejected".into(),
                            },
                            4 => RadiusAccessDecision::Challenge {
                                attributes: vec![(attrs::STATE, b"fixture-state".to_vec())],
                            },
                            identifier => {
                                panic!("unexpected Access-Request identifier {identifier}")
                            }
                        }
                    },
                )
                .await
            }
            AccountingRequest => {
                let sink: std::sync::Arc<dyn server::RadiusAccountingSink> =
                    std::sync::Arc::new(server::StdoutRadiusAccountingSink::with_writer(
                        std::sync::Arc::new(std::sync::Mutex::new(
                            Box::new(VecSink::default()) as Box<dyn std::io::Write + Send>
                        )),
                    ));
                server::handle_radius_accounting_request(socket, peer, request, secret, sink).await
            }
            CoARequest | DisconnectRequest => {
                server::handle_radius_coa_request(socket, peer, request, secret).await
            }
            _ => unreachable!(),
        };
        assert!(
            matches!(
                (code, accepted, &result),
                (_, true, Ok(()))
                    | (AccessRequest, false, Err(QidError::Unauthorized { .. }))
                    | (AccountingRequest, false, Err(QidError::BadRequest { .. }))
            ),
            "unexpected handler result for {code:?} (expected acceptance: {accepted}): {result:?}"
        );
    }
    Ok(())
}
