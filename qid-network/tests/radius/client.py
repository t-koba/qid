"""Exercise qid's UDP handlers with packets encoded and verified by pyrad."""

import hashlib
import hmac
import io
import socket
import sys

from pyrad import packet
from pyrad.dictionary import Dictionary


def verify_access_response_message_authenticator(
    raw_reply, request_authenticator, secret, label
):
    packet_length = int.from_bytes(raw_reply[2:4], "big")
    assert packet_length == len(raw_reply), f"{label}: inconsistent RADIUS length"
    attributes = []
    offset = 20
    while offset < packet_length:
        assert offset + 2 <= packet_length, f"{label}: truncated attribute header"
        kind, length = raw_reply[offset], raw_reply[offset + 1]
        assert 2 <= length <= packet_length - offset, (
            f"{label}: invalid attribute length"
        )
        attributes.append((kind, offset + 2, length - 2))
        offset += length
    assert attributes and attributes[0][0] == 80, (
        f"{label}: Message-Authenticator is not first"
    )
    authenticators = [item for item in attributes if item[0] == 80]
    assert len(authenticators) == 1, f"{label}: expected exactly one Message-Authenticator"
    _, value_offset, value_length = authenticators[0]
    assert value_length == 16, f"{label}: invalid Message-Authenticator length"
    signed = bytearray(raw_reply)
    signed[4:20] = request_authenticator
    signed[value_offset:value_offset + 16] = bytes(16)
    expected = hmac.new(secret, signed, hashlib.md5).digest()
    actual = raw_reply[value_offset:value_offset + 16]
    assert hmac.compare_digest(actual, expected), f"{label}: invalid Message-Authenticator"


def radius_attributes(raw_packet):
    packet_length = int.from_bytes(raw_packet[2:4], "big")
    assert packet_length == len(raw_packet), "inconsistent RADIUS length"
    attributes = []
    offset = 20
    while offset < packet_length:
        assert offset + 2 <= packet_length, "truncated RADIUS attribute header"
        kind, length = raw_packet[offset], raw_packet[offset + 1]
        assert 2 <= length <= packet_length - offset, "invalid RADIUS attribute length"
        attributes.append((kind, raw_packet[offset + 2:offset + length]))
        offset += length
    return attributes


def exchange(
    udp, request, message_authenticator, response_code, secret,
    error_cause=None, echoed_context=(),
):
    label = f"request {request.code}, Message-Authenticator={message_authenticator}"
    wire = request.RequestPacket()
    request_authenticator = wire[4:20]
    assert (80 in packet.Packet(packet=wire)) == message_authenticator, label
    udp.settimeout(0.25 if response_code is None else 2)
    udp.send(wire)
    # Observe any datagram for negative cases, even one pyrad would discard.
    try:
        raw_reply = udp.recv(4096)
    except TimeoutError:
        assert response_code is None, f"{label}: no response"
        return
    assert response_code is not None, f"{label}: unexpected datagram"
    reply = request.CreateReply(packet=raw_reply)
    assert request.VerifyReply(reply), f"{label}: invalid reply authenticator or ID"
    assert reply.code == response_code, f"{label}: unexpected reply code {reply.code}"
    if response_code in (packet.AccessAccept, packet.AccessReject, packet.AccessChallenge):
        verify_access_response_message_authenticator(
            raw_reply, request_authenticator, secret, label
        )
    if response_code == packet.AccountingResponse:
        assert 80 not in reply, "Accounting-Response carried Message-Authenticator"
    if error_cause is not None:
        attributes = radius_attributes(raw_reply)
        errors = [value for kind, value in attributes if kind == 101]
        assert errors == [error_cause.to_bytes(4, "big")], (
            f"{label}: expected Error-Cause {error_cause}"
        )
        context = sorted(
            (kind, value)
            for kind, value in attributes
            if kind in (24, 33)
        )
        assert context == sorted(echoed_context), f"{label}: state context was not echoed"


def main(port, secret):
    dictionary = Dictionary(io.StringIO(
        "ATTRIBUTE User-Name 1 string\n"
        "ATTRIBUTE Session-Timeout 27 integer\n"
        "ATTRIBUTE Acct-Status-Type 40 integer\n"
        "ATTRIBUTE Acct-Session-Id 44 string\n"
        "ATTRIBUTE State 24 string\n"
        "ATTRIBUTE Proxy-State 33 string\n"
        "ATTRIBUTE Error-Cause 101 integer\n"
    ))
    common = {"dict": dictionary, "secret": secret}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.connect(("127.0.0.1", port))
        for ident, ma, response_code in (
            (1, True, packet.AccessAccept),
            (2, False, None),
            (3, True, packet.AccessReject),
            (4, True, packet.AccessChallenge),
        ):
            request = packet.AuthPacket(
                id=ident, authenticator=bytes([ident]) * 16, User_Name="radius-fixture",
                message_authenticator=ma, **common,
            )
            exchange(udp, request, ma, response_code, secret)

        for ident, ma in ((3, False), (4, True)):
            request = packet.AcctPacket(
                id=ident, Acct_Status_Type=1, Acct_Session_Id="fixture-session",
                message_authenticator=ma, **common,
            )
            exchange(udp, request, ma, None if ma else packet.AccountingResponse, secret)

        for ident, code, nak, attrs, state in (
            (5, packet.CoARequest, packet.CoANAK, {"Session_Timeout": 30}, "opaque-state"),
            (7, packet.DisconnectRequest, packet.DisconnectNAK, {}, None),
        ):
            for offset, ma in enumerate((False, True)):
                context = {"Proxy_State": "opaque-proxy-state"}
                expected_context = [(33, b"opaque-proxy-state")]
                if state is not None:
                    context["State"] = state
                    expected_context.append((24, state.encode("ascii")))
                request = packet.CoAPacket(
                    code=code, id=ident + offset, Acct_Session_Id="fixture-session",
                    message_authenticator=ma, **attrs, **context, **common,
                )
                exchange(udp, request, ma, nak, secret, 406, expected_context)


if __name__ == "__main__":
    main(int(sys.argv[1]), sys.argv[2].encode("ascii"))
