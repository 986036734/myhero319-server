#!/usr/bin/env python3
"""Minimal, LAN-only MyHero (2013) launcher protocol stub.

This does not execute or modify the original client.  It implements only the
launcher framing and the three small command replies currently supported by
static-analysis evidence.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import struct


MAX_FRAME_SIZE = 1024 * 1024
PROTOCOL_FAMILY = 0x01
LOGIN_REQUEST = 0x05
LOGIN_RESPONSE = 0x06
SELECT_SERVER_REQUEST = 0x07
SELECT_SERVER_RESPONSE = 0x08
SERVER_STATE_REQUEST = 0x09
SERVER_STATE_RESPONSE = 0x0A


def encode_frame(payload: bytes) -> bytes:
    if len(payload) > 0xFFFFFF:
        raise ValueError("payload exceeds the protocol's 24-bit length field")
    return struct.pack("<I", len(payload)) + payload


async def read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    header_bytes = await reader.readexactly(4)
    header = struct.unpack("<I", header_bytes)[0]
    size = header & 0xFFFFFF
    if size > MAX_FRAME_SIZE:
        raise ValueError(f"frame size {size} exceeds safety limit {MAX_FRAME_SIZE}")
    return header, await reader.readexactly(size)


def make_response(payload: bytes) -> bytes | None:
    if len(payload) < 2 or payload[0] != PROTOCOL_FAMILY:
        return None
    command = payload[1]
    if command == LOGIN_REQUEST:
        return bytes((PROTOCOL_FAMILY, LOGIN_RESPONSE, 0x00))
    if command == SELECT_SERVER_REQUEST:
        return bytes((PROTOCOL_FAMILY, SELECT_SERVER_RESPONSE, 0x00))
    if command == SERVER_STATE_REQUEST:
        return bytes((PROTOCOL_FAMILY, SERVER_STATE_RESPONSE, 0x00, 0x00))
    return None


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    peer = writer.get_extra_info("peername")
    logging.info("connected peer=%r", peer)
    try:
        while True:
            header, payload = await read_frame(reader)
            logging.info("recv peer=%r header=0x%08x payload=%s", peer, header, payload.hex())
            response = make_response(payload)
            if response is None:
                logging.warning("unsupported packet peer=%r payload=%s", peer, payload.hex())
                continue
            writer.write(encode_frame(response))
            await writer.drain()
            logging.info("sent peer=%r payload=%s", peer, response.hex())
    except asyncio.IncompleteReadError:
        logging.info("disconnected peer=%r", peer)
    except (ConnectionError, ValueError) as error:
        logging.warning("connection ended peer=%r error=%s", peer, error)
    finally:
        writer.close()
        await writer.wait_closed()


async def serve(host: str, port: int) -> None:
    server = await asyncio.start_server(handle_client, host, port)
    addresses = ", ".join(str(sock.getsockname()) for sock in server.sockets or ())
    logging.info("MyHero launcher stub listening on %s", addresses)
    async with server:
        await server.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="bind address; use 0.0.0.0 only on a trusted LAN")
    parser.add_argument("--port", type=int, default=7002)
    parser.add_argument("--log-level", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    logging.basicConfig(level=getattr(logging, args.log_level), format="%(asctime)s %(levelname)s %(message)s")
    try:
        asyncio.run(serve(args.host, args.port))
    except KeyboardInterrupt:
        logging.info("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
