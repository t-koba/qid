#!/usr/bin/env python3
"""Pinned pyrad2 client for the ignored qidd RADIUS/1.1 peer test."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from pyrad2.constants import PacketType
from pyrad2.dictionary import Dictionary
from pyrad2.radsec.client import RadSecClient
from pyrad2.radsec.v11 import RadiusVersion


def contains_attribute(wire: bytes, code: int) -> bool:
    if len(wire) < 20:
        raise AssertionError("RADIUS packet is shorter than its header")
    offset = 20
    while offset < len(wire):
        if offset + 2 > len(wire):
            raise AssertionError("RADIUS attribute header is truncated")
        attribute_code, length = wire[offset], wire[offset + 1]
        if length < 2 or offset + length > len(wire):
            raise AssertionError("RADIUS attribute length is invalid")
        if attribute_code == code:
            return True
        offset += length
    return False


def raw_reply(packet, label: str) -> bytes:
    wire = packet.raw_packet
    if not isinstance(wire, bytes):
        raise AssertionError(f"{label} has no raw response packet")
    return wire


def verify_v11_wire(
    wire: bytes, code: PacketType, token: bytes, label: str
) -> None:
    if len(wire) < 20 or wire[0] != code:
        raise AssertionError(f"{label} has the wrong RADIUS/1.1 code or length")
    if int.from_bytes(wire[2:4], "big") != len(wire):
        raise AssertionError(f"{label} Length field does not match the wire size")
    if wire[1] != 0 or wire[4:8] != token or wire[8:20] != b"\x00" * 12:
        raise AssertionError(f"{label} has invalid RADIUS/1.1 reserved fields or Token")
    if contains_attribute(wire, 80):
        raise AssertionError(f"{label} wire contains Message-Authenticator")


async def exchange(args: argparse.Namespace) -> None:
    dictionary_path = Path(args.work_dir) / "pyrad2.dict"
    dictionary_path.write_text(
        "ATTRIBUTE User-Name 1 string\n"
        "ATTRIBUTE Proxy-State 33 octets\n"
        "ATTRIBUTE Message-Authenticator 80 octets\n",
        encoding="ascii",
    )
    client = RadSecClient(
        server=args.server,
        port=args.port,
        # RADIUS/1.1 does not use this placeholder or any shared secret.
        secret=b"unused-by-radius-1.1",
        dict=Dictionary(str(dictionary_path)),
        certfile=args.client_cert,
        keyfile=args.client_key,
        certfile_server=args.server_ca,
        check_hostname=True,
        retries=1,
        timeout=4,
        reconnect_backoff=0,
        radius_versions=(RadiusVersion.V1_1,),
    )
    try:
        mapped = client.create_auth_packet(
            User_Name="alice", Proxy_State=[b"pyrad2-peer"]
        )
        if mapped.has_message_authenticator():
            raise AssertionError(
                "RADIUS/1.1 request unexpectedly has Message-Authenticator"
            )
        accepted = await client.send_packet(mapped)
        if accepted is None:
            raise AssertionError(
                f"mapped request received no reply: {client.last_error!r}"
            )
        if accepted.code != PacketType.AccessAccept:
            raise AssertionError(
                f"mapped user got RADIUS code {accepted.code}, not Access-Accept"
            )
        token = mapped.token
        if token is None or accepted.token != token:
            raise AssertionError("Access-Accept did not echo the request Token")
        if accepted["Proxy-State"] != [b"pyrad2-peer"]:
            raise AssertionError("Access-Accept did not echo Proxy-State")
        if mapped.radius_version is not RadiusVersion.V1_1:
            raise AssertionError("client did not negotiate strict RADIUS/1.1")

        writer = client._writer
        ssl_object = None if writer is None else writer.get_extra_info("ssl_object")
        if ssl_object is None or ssl_object.version() != "TLSv1.3":
            raise AssertionError("peer did not establish TLS 1.3")
        if ssl_object.selected_alpn_protocol() != "radius/1.1":
            raise AssertionError("peer did not negotiate ALPN radius/1.1")

        first_wire = mapped.request_packet()
        verify_v11_wire(first_wire, PacketType.AccessRequest, token, "Access-Request")
        verify_v11_wire(
            raw_reply(accepted, "Access-Accept"),
            PacketType.AccessAccept,
            token,
            "Access-Accept",
        )

        repeated = await client.send_packet(mapped)
        if mapped.token != token or mapped.request_packet() != first_wire:
            raise AssertionError(
                "retransmission changed the request Token or wire bytes"
            )
        if repeated is None or repeated.code != PacketType.AccessAccept:
            raise AssertionError(
                "same-Token retransmission did not receive Access-Accept"
            )
        if repeated.token != token:
            raise AssertionError(
                "retransmission response did not echo the reused Token"
            )
        verify_v11_wire(
            raw_reply(repeated, "retransmitted Access-Accept"),
            PacketType.AccessAccept,
            token,
            "retransmitted Access-Accept",
        )

        unmapped = client.create_auth_packet(
            User_Name="unmapped-user", Proxy_State=[b"pyrad2-peer"]
        )
        rejected = await client.send_packet(unmapped)
        if rejected is None:
            raise AssertionError(
                f"unmapped request received no reply: {client.last_error!r}"
            )
        next_token = unmapped.token
        expected_next = (int.from_bytes(token, "big") + 1) & 0xFFFFFFFF
        if next_token is None or int.from_bytes(next_token, "big") != expected_next:
            raise AssertionError("new request did not advance the per-connection Token")
        if rejected.code != PacketType.AccessReject or rejected.token != next_token:
            raise AssertionError(
                "unmapped Access-Reject did not match its request Token"
            )
        verify_v11_wire(
            unmapped.request_packet(),
            PacketType.AccessRequest,
            next_token,
            "unmapped Access-Request",
        )
        verify_v11_wire(
            raw_reply(rejected, "Access-Reject"),
            PacketType.AccessReject,
            next_token,
            "Access-Reject",
        )
        if rejected["Proxy-State"] != [b"pyrad2-peer"]:
            raise AssertionError("Access-Reject did not echo Proxy-State")

        print(
            "pyrad2 3.2: TLS 1.3 / ALPN radius/1.1; mapped Access-Accept; "
            "same-Token request resend; unmapped Access-Reject; "
            "no Message-Authenticator"
        )
    finally:
        await client.close()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--client-cert", required=True)
    parser.add_argument("--client-key", required=True)
    parser.add_argument("--server-ca", required=True)
    parser.add_argument("--work-dir", required=True)
    asyncio.run(exchange(parser.parse_args()))


if __name__ == "__main__":
    main()
