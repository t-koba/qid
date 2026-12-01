"""Exercise qid's UDP handlers with packets encoded and verified by pyrad."""

import io
import socket
import sys

from pyrad import packet
from pyrad.dictionary import Dictionary


def exchange(udp, request, message_authenticator, response_code):
    label = f"request {request.code}, Message-Authenticator={message_authenticator}"
    wire = request.RequestPacket()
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
    if response_code == packet.AccountingResponse:
        assert 80 not in reply, "Accounting-Response carried Message-Authenticator"


def main(port, secret):
    dictionary = Dictionary(io.StringIO(
        "ATTRIBUTE User-Name 1 string\n"
        "ATTRIBUTE Session-Timeout 27 integer\n"
        "ATTRIBUTE Acct-Status-Type 40 integer\n"
        "ATTRIBUTE Acct-Session-Id 44 string\n"
    ))
    common = {"dict": dictionary, "secret": secret}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.connect(("127.0.0.1", port))
        for ident, ma in ((1, True), (2, False)):
            request = packet.AuthPacket(
                id=ident, authenticator=bytes([ident]) * 16, User_Name="radius-fixture",
                message_authenticator=ma, **common,
            )
            exchange(udp, request, ma, packet.AccessAccept if ma else None)

        for ident, ma in ((3, False), (4, True)):
            request = packet.AcctPacket(
                id=ident, Acct_Status_Type=1, Acct_Session_Id="fixture-session",
                message_authenticator=ma, **common,
            )
            exchange(udp, request, ma, None if ma else packet.AccountingResponse)

        for ident, code, ack, attrs in (
            (5, packet.CoARequest, packet.CoAACK, {"Session_Timeout": 30}),
            (7, packet.DisconnectRequest, packet.DisconnectACK, {}),
        ):
            for offset, ma in enumerate((False, True)):
                request = packet.CoAPacket(
                    code=code, id=ident + offset, Acct_Session_Id="fixture-session",
                    message_authenticator=ma, **attrs, **common,
                )
                exchange(udp, request, ma, ack)


if __name__ == "__main__":
    main(int(sys.argv[1]), sys.argv[2].encode("ascii"))
