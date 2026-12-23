use super::*;
use qid_core::error::QidError;
use qid_network::{
    RadiusCode,
    server::{self},
};

const EAP_CHALLENGE: &str =
    "0b17002d404c7634347c51117ace4997b97a5cf2501260c78a2e27bdcad1ca46efc5017ec86e4f070109000501";

const MA_FIRST: &str = "02170032e1ed771f5ef08e8621bd19820078e45d50128f7663ff9aa7bf153131b67011dddc8d1b0600000e104f0603090004";

#[test]
fn response_normalizes_access_message_authenticator_to_first_position() {
    let request = wire(ACCESS);
    let request_authenticator: [u8; 16] = request[4..20].try_into().unwrap();
    for (attributes, code, expected) in [
        (
            vec![
                (27, vec![0, 0, 14, 16]),
                (80, vec![0; 16]),
                (79, vec![3, 9, 0, 4]),
            ],
            RadiusCode::AccessAccept,
            MA_FIRST,
        ),
        (
            vec![
                (80, vec![7; 16]),
                (27, vec![0, 0, 14, 16]),
                (79, vec![3, 9, 0, 4]),
            ],
            RadiusCode::AccessAccept,
            MA_FIRST,
        ),
        (
            vec![
                (27, vec![0, 0, 14, 16]),
                (18, b"ok".to_vec()),
                (80, vec![0xcc; 16]),
            ],
            RadiusCode::AccessAccept,
            ACCESS_ACCEPT,
        ),
        (
            vec![(79, vec![4, 9, 0, 4]), (80, vec![0; 16])],
            RadiusCode::AccessReject,
            EAP_REJECT,
        ),
        (
            vec![(79, wire("0109000501")), (80, vec![0; 16])],
            RadiusCode::AccessChallenge,
            EAP_CHALLENGE,
        ),
    ] {
        let answer = server::encode_radius_response(
            request[1],
            &request_authenticator,
            code,
            attributes,
            SECRET,
        )
        .unwrap();
        assert_eq!(answer, wire(expected));
    }
    let auto = server::encode_radius_response(
        request[1],
        &request_authenticator,
        RadiusCode::AccessAccept,
        vec![(27, vec![0, 0, 14, 16]), (79, vec![3, 9, 0, 4])],
        SECRET,
    )
    .unwrap();
    assert_eq!(auto, wire(EAP_ACCEPT));
    let auto_reject = server::encode_radius_response(
        request[1],
        &request_authenticator,
        RadiusCode::AccessReject,
        vec![(79, vec![4, 9, 0, 4])],
        SECRET,
    )
    .unwrap();
    assert_eq!(auto_reject, wire(EAP_REJECT));
}

#[test]
fn response_rejects_duplicate_malformed_or_forbidden_message_authenticator() {
    let request = wire(ACCESS);
    let request_authenticator: [u8; 16] = request[4..20].try_into().unwrap();
    assert!(matches!(
        server::encode_radius_response(
            request[1],
            &request_authenticator,
            RadiusCode::AccessReject,
            vec![(80, vec![0; 16]), (79, wire("04090004")), (80, vec![1; 16])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        server::encode_radius_response(
            request[1],
            &request_authenticator,
            RadiusCode::AccessChallenge,
            vec![
                (80, vec![0; 16]),
                (79, wire("0109000501")),
                (80, vec![1; 16])
            ],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    for bad in [vec![0; 15], vec![0; 17], vec![0; 0]] {
        assert!(matches!(
            server::encode_radius_response(
                request[1],
                &request_authenticator,
                RadiusCode::AccessAccept,
                vec![(79, vec![3, 9, 0, 4]), (80, bad)],
                SECRET,
            )
            .unwrap_err(),
            QidError::BadRequest { .. }
        ));
    }
    assert!(matches!(
        server::encode_radius_response(
            40,
            &request_authenticator,
            RadiusCode::AccountingResponse,
            vec![(80, vec![0; 16])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        server::encode_radius_response(
            40,
            &request_authenticator,
            RadiusCode::AccountingResponse,
            vec![(79, vec![3, 9, 0, 4]), (80, vec![0; 16])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
    assert!(matches!(
        server::encode_radius_response(
            40,
            &request_authenticator,
            RadiusCode::AccountingResponse,
            vec![(79, vec![3, 9, 0, 4])],
            SECRET,
        )
        .unwrap_err(),
        QidError::BadRequest { .. }
    ));
}
