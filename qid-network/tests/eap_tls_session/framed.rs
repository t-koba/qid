use super::*;

// Small enough to fragment handshake flights and the TLS 1.3 success record.
const FRAME_LIMIT: usize = 22;

fn assert_not_authenticated(server: &EapTlsConversation) {
    assert!(server.peer_certificate_chain().is_err());
    assert!(server.protocol_version().is_err());
    assert!(server.export_msk().is_err());
}

fn request(progress: EapTlsProgress, previous_id: u8) -> TestResult<EapFrame> {
    let EapTlsProgress::Request(frame) = progress else {
        return Err("expected another EAP-TLS Request".into());
    };
    assert_eq!(frame.identifier, previous_id.wrapping_add(1));
    assert_eq!(frame.code, EapCode::Request);
    assert_eq!(frame.method, Some(EapMethod::Tls));
    assert!(usize::from(frame.length) <= FRAME_LIMIT);
    Ok(frame)
}

fn respond(
    server: &mut EapTlsConversation,
    outstanding: &EapFrame,
    packet: EapTlsPacket<'_>,
) -> TestResult<EapTlsProgress> {
    assert_eq!(outstanding.code, EapCode::Request);
    let response = packet.encode(EapCode::Response, outstanding.identifier, FRAME_LIMIT)?;
    Ok(server.process(&response)?)
}

fn send_peer_flight(
    server: &mut EapTlsConversation,
    mut outstanding: EapFrame,
    tls: &[u8],
) -> TestResult<(EapTlsProgress, u8)> {
    for packet in fragment_message(tls, LIMIT, FRAME_LIMIT)? {
        assert_not_authenticated(server);
        let next = respond(server, &outstanding, packet)?;
        if !matches!(
            packet,
            EapTlsPacket::Data {
                more_fragments: true,
                ..
            }
        ) {
            return Ok((next, outstanding.identifier));
        }
        outstanding = request(next, outstanding.identifier)?;
        assert_eq!(
            EapTlsPacket::parse(&outstanding, FRAME_LIMIT)?,
            EapTlsPacket::Ack
        );
    }
    Err("missing peer fragment".into())
}

fn receive_server_flight(
    server: &mut EapTlsConversation,
    client: &mut ClientConnection,
    mut outstanding: EapFrame,
) -> TestResult<EapFrame> {
    let mut incoming = EapTlsReassembler::new(LIMIT, FRAME_LIMIT);
    // Each ACK must yield exactly the next fragment until the flight is complete.
    assert_eq!(incoming.push(&outstanding)?, EapTlsReassembly::NeedAck);
    for _ in 0..LIMIT {
        let next = respond(server, &outstanding, EapTlsPacket::Ack)?;
        outstanding = request(next, outstanding.identifier)?;
        match incoming.push(&outstanding)? {
            EapTlsReassembly::NeedAck => {}
            EapTlsReassembly::Message(output) => {
                receive(client, &output)?;
                return Ok(outstanding);
            }
            _ => return Err("expected a server data fragment".into()),
        }
    }
    Err("server flight did not finish".into())
}

fn framed_handshake(
    client: &mut ClientConnection,
    server: &ServerConfig,
) -> TestResult<(EapTlsConversation, EapTlsProgress, u8)> {
    let (mut server, start) =
        EapTlsConversation::start(server, u8::MAX, LIMIT, LIMIT, FRAME_LIMIT)?;
    assert_eq!(start.identifier, u8::MAX);
    assert_eq!(
        EapTlsPacket::parse(&start, FRAME_LIMIT)?,
        EapTlsPacket::Start
    );
    let hello = client_flight(client)?;
    assert!(matches!(
        fragment_message(&hello, LIMIT, FRAME_LIMIT)?.next(),
        Some(EapTlsPacket::Data {
            more_fragments: true,
            ..
        })
    ));
    let (next, id) = send_peer_flight(&mut server, start, &hello)?;
    let last = receive_server_flight(&mut server, client, request(next, id)?)?;
    let (next, id) = send_peer_flight(&mut server, last, &client_flight(client)?)?;
    Ok((server, next, id))
}

#[test]
fn framed_handshakes_gate_authorization_and_complete_version_specific_success() -> TestResult {
    for version in [&TLS12, &TLS13] {
        let (client, config, cert) = configs(version, true, false)?;
        let mut client = connect(&Arc::new(client))?;
        let (mut server, mut next, id) = framed_handshake(&mut client, &config)?;
        let tls12 = version.version == TLS12.version;
        if tls12 {
            let last = receive_server_flight(&mut server, &mut client, request(next, id)?)?;
            assert!(!client.is_handshaking());
            assert_not_authenticated(&server);
            next = respond(&mut server, &last, EapTlsPacket::Ack)?;
        }
        assert_eq!(next, EapTlsProgress::AuthorizationRequired);
        assert!(!client.is_handshaking() && !client.wants_write());
        let (label, context): (&[u8], Option<&[u8]>) = if tls12 {
            (b"client EAP encryption", None)
        } else {
            (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13]))
        };
        let mut material = Zeroizing::new([0; 128]);
        client.export_keying_material(&mut material[..], label, context)?;
        let check_credentials = |server: &EapTlsConversation| -> TestResult {
            assert_eq!(server.protocol_version()?, version.version);
            assert!(
                server.peer_certificate_chain()?.first() == cert.as_ref().map(Certificate::der)
            );
            assert!(server.export_msk()?[..] == material[..64], "MSKs differ");
            Ok(())
        };
        check_credentials(&server)?;
        assert_eq!(client.process_new_packets()?.plaintext_bytes_to_read(), 0);
        // The outer caller has authorized the certificate; only now start success.
        let next = server.begin_success()?;
        if tls12 {
            assert_eq!(next, EapTlsProgress::SuccessReady);
            check_credentials(&server)?;
            assert!(server.begin_success().is_err());
            assert_not_authenticated(&server);
        } else {
            check_credentials(&server)?;
            let last = receive_server_flight(&mut server, &mut client, request(next, id)?)?;
            assert_eq!(client.process_new_packets()?.plaintext_bytes_to_read(), 1);
            let mut indication = [0xff];
            client.reader().read_exact(&mut indication)?;
            assert_eq!(indication, [0x00]);
            check_credentials(&server)?;
            assert_eq!(
                respond(&mut server, &last, EapTlsPacket::Ack)?,
                EapTlsProgress::SuccessReady
            );
            check_credentials(&server)?;
            let repeated =
                EapTlsPacket::Ack.encode(EapCode::Response, last.identifier, FRAME_LIMIT)?;
            assert_rejected(server, &repeated, &repeated)?;
        }
    }
    Ok(())
}

#[test]
fn framed_success_rejects_calls_out_of_sequence() -> TestResult {
    let (client, config, _) = configs(&TLS12, true, false)?;
    let mut client = connect(&Arc::new(client))?;
    let (mut server, next, id) = framed_handshake(&mut client, &config)?;
    let last = receive_server_flight(&mut server, &mut client, request(next, id)?)?;
    let error = server
        .begin_success()
        .err()
        .ok_or("started success before the TLS 1.2 Finished was acknowledged")?;
    assert!(error.tls_output.is_empty());
    assert_not_authenticated(&server);
    assert!(respond(&mut server, &last, EapTlsPacket::Ack).is_err());

    let (client, config, _) = configs(&TLS13, true, false)?;
    let client = Arc::new(client);
    let (mut server, start) = EapTlsConversation::start(&config, 10, LIMIT, LIMIT, FRAME_LIMIT)?;
    let hello = client_flight(&mut connect(&client)?)?;
    let first = fragment_message(&hello, LIMIT, FRAME_LIMIT)?
        .next()
        .ok_or("missing ClientHello")?;
    assert!(server.begin_success().is_err());
    assert!(respond(&mut server, &start, first).is_err());

    let (server, next, id) = framed_handshake(&mut connect(&client)?, &config)?;
    assert_eq!(next, EapTlsProgress::AuthorizationRequired);
    let ack = EapTlsPacket::Ack.encode(EapCode::Response, id, FRAME_LIMIT)?;
    assert_rejected(server, &ack, &ack)?;

    let (mut server, next, id) = framed_handshake(&mut connect(&client)?, &config)?;
    assert_eq!(next, EapTlsProgress::AuthorizationRequired);
    let flight = request(server.begin_success()?, id)?;
    assert!(server.begin_success().is_err());
    assert_not_authenticated(&server);
    assert!(respond(&mut server, &flight, EapTlsPacket::Ack).is_err());
    Ok(())
}

#[test]
fn framed_tls13_success_requires_a_matching_empty_final_response() -> TestResult {
    let (client, config, _) = configs(&TLS13, true, false)?;
    let client = Arc::new(client);
    for stale in [true, false] {
        let mut client = connect(&client)?;
        let (mut server, next, id) = framed_handshake(&mut client, &config)?;
        assert_eq!(next, EapTlsProgress::AuthorizationRequired);
        let flight = request(server.begin_success()?, id)?;
        let stale_id = flight.identifier;
        let last = receive_server_flight(&mut server, &mut client, flight)?;
        let valid = EapTlsPacket::Ack.encode(EapCode::Response, last.identifier, FRAME_LIMIT)?;
        let invalid = if stale {
            EapTlsPacket::Ack.encode(EapCode::Response, stale_id, FRAME_LIMIT)?
        } else {
            EapTlsPacket::Data {
                total_len: None,
                more_fragments: false,
                data: &[0],
            }
            .encode(EapCode::Response, last.identifier, FRAME_LIMIT)?
        };
        assert_rejected(server, &invalid, &valid)?;
    }
    Ok(())
}

fn assert_rejected(
    mut exchange: EapTlsConversation,
    invalid: &EapFrame,
    valid: &EapFrame,
) -> TestResult {
    let failure = exchange
        .process(invalid)
        .err()
        .ok_or("accepted an invalid response")?;
    assert!(matches!(failure.error, QidError::BadRequest { .. }));
    assert!(failure.tls_output.is_empty());
    let failed = exchange
        .process(valid)
        .err()
        .ok_or("failed conversation resumed")?;
    assert!(failed.to_string().contains("conversation has failed"));
    assert_not_authenticated(&exchange);
    Ok(())
}

#[test]
fn framed_handshake_rejects_unexpected_responses_and_stays_failed() -> TestResult {
    let (client, server, _) = configs(&TLS13, true, false)?;
    let hello = client_flight(&mut connect(&Arc::new(client))?)?;
    let mut fragments = fragment_message(&hello, LIMIT, FRAME_LIMIT)?;
    let first = fragments.next().ok_or("missing ClientHello fragment")?;
    let continuation = fragments.next().ok_or("missing ClientHello continuation")?;
    let start = || EapTlsConversation::start(&server, 10, LIMIT, LIMIT, FRAME_LIMIT);
    let encode = |packet: EapTlsPacket<'_>, id| packet.encode(EapCode::Response, id, FRAME_LIMIT);

    for (code, method) in [
        (EapCode::Request, EapMethod::Tls),
        (EapCode::Response, EapMethod::Identity),
    ] {
        let (exchange, request) = start()?;
        let valid = encode(first, request.identifier)?;
        let invalid = EapFrame {
            code,
            method: Some(method),
            ..valid.clone()
        };
        assert_rejected(exchange, &invalid, &valid)?;
    }

    let (mut exchange, initial) = start()?;
    let ack = request(respond(&mut exchange, &initial, first)?, initial.identifier)?;
    assert_rejected(
        exchange,
        &encode(EapTlsPacket::Ack, ack.identifier)?,
        &encode(continuation, ack.identifier)?,
    )?;

    for stale in [true, false] {
        let (mut exchange, initial) = start()?;
        let (next, id) = send_peer_flight(&mut exchange, initial, &hello)?;
        let flight = request(next, id)?;
        // A duplicate ACK with the old identifier must not release another fragment.
        assert!(matches!(
            EapTlsPacket::parse(&flight, FRAME_LIMIT)?,
            EapTlsPacket::Data {
                more_fragments: true,
                ..
            }
        ));
        let next = request(
            respond(&mut exchange, &flight, EapTlsPacket::Ack)?,
            flight.identifier,
        )?;
        assert!(matches!(
            EapTlsPacket::parse(&next, FRAME_LIMIT)?,
            EapTlsPacket::Data {
                more_fragments: true,
                ..
            }
        ));
        let valid = encode(EapTlsPacket::Ack, next.identifier)?;
        let invalid = if stale {
            encode(EapTlsPacket::Ack, flight.identifier)?
        } else {
            encode(first, next.identifier)?
        };
        assert_rejected(exchange, &invalid, &valid)?;
    }
    Ok(())
}

#[test]
fn framed_handshake_preserves_the_fatal_tls_alert() -> TestResult {
    let (_, server, _) = configs(&TLS13, true, false)?;
    let (mut exchange, start) = EapTlsConversation::start(&server, 10, LIMIT, LIMIT, FRAME_LIMIT)?;
    let data = &[0, 3, 3, 0, 1, 0];
    let malformed = EapTlsPacket::Data {
        total_len: None,
        more_fragments: false,
        data,
    }
    .encode(EapCode::Response, start.identifier, FRAME_LIMIT)?;
    let failure = exchange
        .process(&malformed)
        .err()
        .ok_or("accepted malformed TLS")?;
    let expected = EapTlsServerSession::new(&server, LIMIT, LIMIT)?
        .process(data)
        .err()
        .ok_or("expected fatal TLS alert")?;
    assert!(!expected.tls_output.is_empty());
    assert_eq!(failure.tls_output, expected.tls_output);
    assert_eq!(failure.to_string(), expected.to_string());
    assert_not_authenticated(&exchange);
    Ok(())
}
