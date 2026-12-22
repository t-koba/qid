use super::*;

#[tokio::test]
async fn radsec_accounting_over_tls_respects_enable_flag() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, mapped] = &pki;
    let request = accounting_request(7);

    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let tls = transport_config(addr, &pki, realm, &[mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        Some(SECRET.to_vec()),
        true,
        false,
        reject_access(),
        None,
        accepting_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect(addr, ca, mapped).await?;
    verify_accounting_response(&request, &exchange_tls(&mut stream, &request).await?)?;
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
    timeout(IO_TIMEOUT, stream.write_all(&request)).await??;
    let mut byte = [0];
    assert!(!matches!(
        timeout(IO_TIMEOUT, stream.read(&mut byte)).await?,
        Ok(1)
    ));
    stop.send(()).ok();
    server.await??;
    Ok(())
}
#[tokio::test]
async fn radsec_v11_accounting_respects_enable_flag() -> anyhow::Result<()> {
    for enabled in [true, false] {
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
            enabled,
            false,
            reject_access(),
            None,
            accepting_accounting_sink(),
            shutdown,
        ));
        let mut stream = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
        let request = accounting_v11_request([0x11, 0x22, 0x33, 0x44])?;
        if enabled {
            let response = exchange_tls(&mut stream, &request).await?;
            assert_eq!(response[0], RadiusCode::AccountingResponse.as_byte());
            let packet = verify_v11(&request, &response)?;
            assert_eq!(packet.code, RadiusCode::AccountingResponse);
            let proxy_state = packet
                .attributes
                .iter()
                .filter(|attribute| attribute.kind == attrs::PROXY_STATE)
                .map(|attribute| attribute.value.to_vec())
                .collect::<Vec<_>>();
            assert_eq!(
                proxy_state,
                vec![b"first-proxy".to_vec(), b"second-proxy".to_vec()]
            );
            assert!(
                packet
                    .attributes
                    .iter()
                    .all(|attribute| attribute.kind == attrs::PROXY_STATE)
            );
        } else {
            assert_v11_protocol_error(&mut stream, &request, 405).await?;
        }
        stop.send(()).ok();
        server.await??;
    }
    Ok(())
}
#[tokio::test]
async fn radsec_accounting_sink_failure_withholds_radsec_response() -> anyhow::Result<()> {
    let mut config = crate::tests::minimal_config();
    let realm = &mut config.realms[0];
    let pki = issue_pki("localhost")?;
    let [Identity(ca, _), _, mapped] = &pki;
    let request = accounting_request(7);
    let tcp = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = tcp.local_addr()?;
    let tls = transport_config(addr, &pki, realm, &[mapped])?;
    let (stop, shutdown) = oneshot::channel();
    let server = tokio::spawn(serve_radsec(
        tls,
        tcp,
        Some(SECRET.to_vec()),
        true,
        false,
        reject_access(),
        None,
        failing_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect(addr, ca, mapped).await?;
    timeout(IO_TIMEOUT, stream.write_all(&request)).await??;
    // Sink failure propagates as Err, so the TLS dispatch sends no reply bytes:
    // the stream either closes (EOF) or stays silent, but never carries an
    // Accounting-Response.
    let mut byte = [0];
    assert!(
        !matches!(timeout(IO_TIMEOUT, stream.read(&mut byte)).await?, Ok(1)),
        "failing sink must withhold the RadSec ACK"
    );
    stop.send(()).ok();
    server.await??;
    Ok(())
}
#[tokio::test]
async fn radsec_v11_accounting_sink_failure_returns_506() -> anyhow::Result<()> {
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
        true,
        false,
        reject_access(),
        None,
        failing_accounting_sink(),
        shutdown,
    ));
    let mut stream = connect_with_tls(addr, ca, mapped, &TLS13, Some(b"radius/1.1")).await?;
    let request = accounting_v11_request([0x11, 0x22, 0x33, 0x44])?;
    assert_v11_protocol_error(&mut stream, &request, 506).await?;
    stop.send(()).ok();
    server.await??;
    Ok(())
}
