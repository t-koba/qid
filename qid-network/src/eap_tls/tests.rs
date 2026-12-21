use super::*;
use crate::parse_eap_frame;
use EapCode::{Request, Response};
use EapTlsReassembly::{Message, NeedAck};

fn frame(code: EapCode, method_data: &[u8]) -> EapFrame {
    EapFrame {
        code,
        identifier: 42,
        length: (EAP_TYPE_HEADER_LEN + method_data.len()) as u16,
        method: Some(EapMethod::Tls),
        method_data: method_data.to_vec(),
    }
}

#[test]
fn start_and_ack_are_distinct_from_data() -> QidResult<()> {
    let mut receiver = EapTlsReassembler::new(0, 6);
    let start = EapTlsPacket::Start.encode(Request, 42, 6)?;
    assert_eq!(start, parse_eap_frame(&[1, 42, 0, 6, 13, 0x20])?);
    assert_eq!(receiver.push(&start)?, EapTlsReassembly::Start);
    assert!(EapTlsPacket::Start.encode(Response, 42, 6).is_err());
    for code in [Request, Response] {
        let ack = EapTlsPacket::Ack.encode(code, 42, 6)?;
        assert_eq!(ack, frame(code, &[0]));
        assert_eq!(receiver.push(&ack)?, EapTlsReassembly::Ack);
    }
    Ok(())
}

#[test]
fn unfragmented_data_accepts_both_length_forms() -> QidResult<()> {
    let mut receiver = EapTlsReassembler::new(3, 13);
    for (total_len, wire) in [
        (None, &b"\x00abc"[..]),
        (Some(3), &b"\x80\0\0\0\x03abc"[..]),
    ] {
        let packet = EapTlsPacket::Data {
            total_len,
            more_fragments: false,
            data: b"abc",
        };
        let frame = frame(Response, wire);
        assert_eq!(packet.encode(Response, 42, 13)?, frame);
        assert_eq!(EapTlsPacket::parse(&frame, 13)?, packet);
        assert_eq!(receiver.push(&frame)?, Message(b"abc".to_vec()));
    }
    let frames = fragment_message(b"abc", 3, 9)?
        .map(|packet| packet.encode(Response, 42, 9))
        .collect::<QidResult<Vec<_>>>()?;
    assert_eq!(frames, [frame(Response, b"\x00abc")]);
    Ok(())
}

#[test]
fn fragmented_round_trip_sets_length_and_more_only_when_needed() -> QidResult<()> {
    let data = b"abcdefghijklmn";
    let mut receiver = EapTlsReassembler::new(data.len(), 12);
    let frames = fragment_message(data, data.len(), 12)?
        .enumerate()
        .map(|(i, packet)| packet.encode(Request, i as u8, 12))
        .collect::<QidResult<Vec<_>>>()?;
    assert_eq!(frames.len(), 3);
    for (frame, payload) in frames.iter().zip([
        &b"\xc0\0\0\0\x0eab"[..],
        &b"\x40cdefgh"[..],
        &b"\x00ijklmn"[..],
    ]) {
        assert_eq!(frame.length, 12);
        assert_eq!(frame.method_data, payload);
    }
    assert_eq!(receiver.push(&frames[0])?, NeedAck);
    assert_eq!(receiver.push(&frames[1])?, NeedAck);
    assert_eq!(receiver.push(&frames[2])?, Message(data.to_vec()));
    Ok(())
}

#[test]
fn rejects_invalid_frame_envelopes_and_packet_shapes() {
    let ack = frame(Request, &[0]);
    for invalid in [
        EapFrame {
            code: EapCode::Success,
            ..ack.clone()
        },
        EapFrame {
            method: Some(EapMethod::Identity),
            ..ack.clone()
        },
        EapFrame {
            length: 7,
            ..ack.clone()
        },
        EapFrame { length: 5, ..ack },
        frame(Response, &[0x20]),
    ] {
        assert!(EapTlsPacket::parse(&invalid, 32).is_err(), "{invalid:?}");
    }
    for payload in [
        &b""[..],            // no flags
        b"\x01",             // reserved
        b"\x20a",            // Start with data
        b"\x60",             // Start and M
        b"\xa0\0\0\0\0",     // Start and L
        b"\x80\0\0\0",       // truncated length
        b"\x40",             // empty M fragment
        b"\xc0\0\0\0\x01",   // empty L+M fragment
        b"\x80\0\0\0\0",     // not an ACK
        b"\x80\0\0\0\x02a",  // shorter than declared
        b"\x80\0\0\0\x01ab", // longer than declared
        b"\xc0\0\0\0\x01a",  // M but already at declared length
    ] {
        assert!(
            EapTlsPacket::parse(&frame(Request, payload), 32).is_err(),
            "{payload:?}"
        );
    }
    assert!(EapTlsPacket::Ack.encode(EapCode::Failure, 42, 6).is_err());
}

#[test]
fn rejects_invalid_fragment_sequence() -> QidResult<()> {
    let mut receiver = EapTlsReassembler::new(4, 32);
    assert!(receiver.push(&frame(Request, b"\x40a")).is_err()); // first lacks L
    let first = frame(Request, b"\xc0\0\0\0\x04a");
    for invalid in [
        first.clone(),                        // repeated L+M
        frame(Request, b"\x80\0\0\0\x03bcd"), // repeated L on final
        frame(Request, b"\x00"),              // ACK instead of data
        frame(Request, b"\x20"),              // Start instead of data
        frame(Request, b"\x40"),              // no progress
        frame(Request, b"\x00bc"),            // short final
        frame(Request, b"\x00bcde"),          // overlong final
        frame(Request, b"\x40bcd"),           // exact length but M still set
        frame(Response, b"\x00bcd"),          // different direction
    ] {
        assert_eq!(receiver.push(&first)?, NeedAck);
        assert!(receiver.push(&invalid).is_err(), "{invalid:?}");
    }
    Ok(())
}

#[test]
fn enforces_message_and_frame_limits_independently() -> QidResult<()> {
    let mut receiver = EapTlsReassembler::new(4, 11);
    let first = frame(Request, b"\xc0\0\0\0\x04a");
    assert_eq!(receiver.push(&first)?, NeedAck);
    assert_eq!(
        receiver.push(&frame(Request, b"\x00bcd"))?,
        Message(b"abcd".to_vec())
    );
    // Same frame size, but the declared message is one byte too large.
    assert!(receiver.push(&frame(Request, b"\xc0\0\0\0\x05a")).is_err());
    assert!(receiver.push(&frame(Request, b"\x00abcde")).is_err());
    assert!(receiver.push(&frame(Request, b"\x80\0\0\0\x02ab")).is_err());
    assert!(fragment_message(b"abcde", 4, 11).is_err());
    assert!(fragment_message(b"", 4, 11).is_err());
    assert!(fragment_message(b"abcde", 5, 10).is_err());
    let frames = fragment_message(b"abcdef", 6, 11)?
        .map(|packet| packet.encode(Request, 42, 11))
        .collect::<QidResult<Vec<_>>>()?;
    assert_eq!(
        frames,
        [
            frame(Request, b"\xc0\0\0\0\x06a"),
            frame(Request, b"\x00bcdef")
        ]
    );
    assert!(EapTlsPacket::Ack.encode(Request, 42, 5).is_err());
    Ok(())
}

#[test]
fn eap_length_field_limits_frames_even_with_a_larger_caller_limit() -> QidResult<()> {
    let limit = usize::from(u16::MAX) + 1;
    let message = vec![0xab; limit - FLAGS_FRAME_LEN];
    assert!(
        EapTlsPacket::Data {
            total_len: None,
            more_fragments: false,
            data: &message
        }
        .encode(Response, 42, limit)
        .is_err()
    );
    let frames = fragment_message(&message, message.len(), limit)?
        .map(|packet| packet.encode(Response, 42, limit))
        .collect::<QidResult<Vec<_>>>()?;
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].length, u16::MAX);
    Ok(())
}

#[test]
fn tls_protocol_error_emits_fatal_alert_and_is_terminal() -> Result<(), Box<dyn std::error::Error>>
{
    use std::sync::Arc;

    use rustls::crypto::aws_lc_rs::default_provider;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::version::TLS13;

    let provider = Arc::new(default_provider());
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    const LIMIT: usize = 16 * 1024;
    // Invalid content type: Rustls rejects it as a corrupt message and
    // queues a fatal `decode_error` alert (RFC 9190 section 2.1.4).
    let invalid: &[u8] = &[0, 3, 3, 0, 1, 0];

    let mut session = EapTlsServerSession::new(&server_config, LIMIT, LIMIT)?;
    let failure = match session.process(invalid) {
        Ok(_) => return Err("invalid TLS handshake succeeded".into()),
        Err(failure) => failure,
    };
    if failure.tls_output.is_empty() {
        return Err(format!(
            "limitation: rustls did not queue a fatal alert for {failure:?}; \
                 cannot satisfy RFC 9190 section 2.1.4 for this input"
        )
        .into());
    }
    let alert = failure.tls_output.as_slice();
    assert!(alert.len() >= 7, "alert record too short: {alert:02x?}");
    assert_eq!(alert[0], 0x15, "expected TLS alert record: {alert:02x?}");
    assert_eq!(alert[1], 0x03, "unexpected alert version: {alert:02x?}");
    let record_len = u16::from_be_bytes([alert[3], alert[4]]) as usize;
    assert_eq!(
        record_len,
        alert.len() - 5,
        "alert length mismatch: {alert:02x?}"
    );
    assert_eq!(alert[5], 0x02, "alert must be fatal: {alert:02x?}");
    assert_ne!(
        alert[6], 0x00,
        "alert description must be set: {alert:02x?}"
    );
    assert!(
        session.is_failed(),
        "session must be terminal after TLS error"
    );
    assert!(
        session.export_msk().is_err(),
        "MSK must not export after TLS error"
    );
    assert!(
        session.process(invalid).is_err(),
        "terminal session must reject further input"
    );

    // Bounds errors stay fail-closed without a TLS alert to send.
    let mut bounds = EapTlsServerSession::new(&server_config, 4, LIMIT)?;
    let oversized = [0u8; 5];
    let failure = match bounds.process(&oversized) {
        Ok(_) => return Err("oversized input succeeded".into()),
        Err(failure) => failure,
    };
    assert!(
        failure.tls_output.is_empty(),
        "bounds error must not emit a TLS alert"
    );
    assert!(bounds.is_failed());
    assert!(bounds.export_msk().is_err());

    // The output cap applies to fatal alerts too; an undersized cap must
    // not leak a truncated TLS record to the caller.
    let mut output_bounds = EapTlsServerSession::new(&server_config, LIMIT, 4)?;
    let failure = match output_bounds.process(invalid) {
        Ok(_) => return Err("invalid TLS handshake succeeded".into()),
        Err(failure) => failure,
    };
    assert!(failure.tls_output.is_empty());
    assert!(
        failure
            .error
            .to_string()
            .contains("output exceeds size limit")
    );
    assert!(output_bounds.is_failed());
    Ok(())
}
