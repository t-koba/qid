use super::*;

#[tokio::test]
async fn radsec_coa_over_tls_respects_enable_flag() -> anyhow::Result<()> {
    for (request_code, nak_code, preserves_state) in [
        (RadiusCode::CoARequest, RadiusCode::CoANAK, true),
        (
            RadiusCode::DisconnectRequest,
            RadiusCode::DisconnectNAK,
            false,
        ),
    ] {
        let mut config = crate::tests::minimal_config();
        let realm = &mut config.realms[0];
        let pki = issue_pki("localhost")?;
        let [Identity(ca, _), _, mapped] = &pki;
        let coa_request = coa_tls_request(request_code, 7);

        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            Some(SECRET.to_vec()),
            false,
            true,
            reject_access(),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect(addr, ca, mapped).await?;
        let coa_response = exchange_tls(&mut stream, &coa_request).await?;
        let packet = verify_coa_nak_response(nak_code, &coa_request, &coa_response)?;
        let kinds: Vec<u8> = packet.attributes.iter().map(|attr| attr.kind).collect();
        if preserves_state {
            ensure!(kinds == vec![attrs::PROXY_STATE, attrs::STATE, attrs::ERROR_CAUSE]);
            ensure!(packet.attributes[1].value == b"opaque state");
        } else {
            ensure!(kinds == vec![attrs::PROXY_STATE, attrs::ERROR_CAUSE]);
        }
        ensure!(packet.attributes[0].value == b"proxy");
        ensure!(
            packet
                .attributes
                .iter()
                .find(|attr| attr.kind == attrs::ERROR_CAUSE)
                .map(|attr| attr.value)
                == Some(406u32.to_be_bytes().as_slice())
        );
        stop.send(()).ok();
        server.await??;

        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            Some(SECRET.to_vec()),
            false,
            false,
            reject_access(),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect(addr, ca, mapped).await?;
        timeout(IO_TIMEOUT, stream.write_all(&coa_request)).await??;
        // Disabled CoA is silently dropped: no response bytes arrive, so the
        // read must time out rather than return data or EOF.
        let mut byte = [0];
        assert!(
            timeout(Duration::from_secs(1), stream.read(&mut byte))
                .await
                .is_err(),
            "disabled CoA must not answer"
        );
        // The dropped CoA packet must not close the connection: a following
        // Access-Request on the same stream is still answered.
        let probe = request(10, None, &[]);
        let probe_response = exchange_tls(&mut stream, &probe).await?;
        ensure!(parse_radius_packet(&probe_response)?.code == RadiusCode::AccessReject);
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}
#[tokio::test]
async fn radsec_v11_coa_returns_unsupported_service() -> anyhow::Result<()> {
    for code in [RadiusCode::CoARequest, RadiusCode::DisconnectRequest] {
        let mut config = crate::tests::minimal_config();
        let realm = &mut config.realms[0];
        realm.protocols.network_aaa.radius_tls_profile = RadiusTlsProfile::RadiusV11;
        let pki = issue_pki("localhost")?;
        let [Identity(ca, _), _, mapped] = &pki;
        let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = tcp.local_addr()?;
        let tls = transport_config(addr, &pki, realm, &[mapped])?;
        let (stop, shutdown) = oneshot::channel();
        let server = tokio::spawn(serve_radsec(
            tls,
            tcp,
            None,
            false,
            false,
            reject_access(),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
        let request = encode_radius_v11_packet(&RadiusV11Packet {
            code,
            token: [0x11, 0x22, 0x33, 0x44],
            attributes: vec![RadiusAttribute {
                kind: attrs::PROXY_STATE,
                value: b"proxy",
            }],
        })?;
        assert_v11_protocol_error(&mut stream, &request, 405).await?;
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}
