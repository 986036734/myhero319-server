"""Recover embedded FileDescriptorProto blobs from a native protobuf client."""

from __future__ import annotations

import argparse
from pathlib import Path

from google.protobuf import descriptor_pb2


def read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    cursor = offset
    while cursor < len(data) and shift < 64:
        byte = data[cursor]
        cursor += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, cursor
        shift += 7
    raise ValueError("invalid varint")


def descriptor_starts(data: bytes, filename: bytes):
    cursor = 0
    while True:
        hit = data.find(filename, cursor)
        if hit < 0:
            return
        for start in range(max(0, hit - 7), hit):
            if data[start] != 0x0A:
                continue
            try:
                size, payload = read_varint(data, start + 1)
            except ValueError:
                continue
            if payload == hit and size == len(filename):
                yield start, hit
        cursor = hit + 1


def recover_one(data: bytes, filename: str):
    encoded = filename.encode("utf-8")
    for start, _ in descriptor_starts(data, encoded):
        end = data.find(b"\x00", start)
        if end < 0:
            continue
        blob = data[start:end]
        message = descriptor_pb2.FileDescriptorProto()
        try:
            message.ParseFromString(blob)
        except Exception:
            continue
        if message.name != filename:
            continue
        yield start, end, message, blob


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    data = args.binary.read_bytes()

    marker = b".proto"
    names: set[str] = set()
    cursor = 0
    while True:
        end = data.find(marker, cursor)
        if end < 0:
            break
        begin = end
        while begin > 0 and data[begin - 1] in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-":
            begin -= 1
        raw = data[begin : end + len(marker)]
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError:
            cursor = end + len(marker)
            continue
        if "/" in name or name[0].isalnum():
            names.add(name)
        cursor = end + len(marker)

    found = 0
    for name in sorted(names):
        for start, end, desc, _ in recover_one(data, name):
            found += 1
            print(
                f"0x{start:x}-0x{end:x} {desc.name} "
                f"package={desc.package!r} messages={len(desc.message_type)} "
                f"enums={len(desc.enum_type)} dependencies={len(desc.dependency)}"
            )
            for message in desc.message_type:
                fields = ", ".join(f"{field.name}:{field.number}" for field in message.field)
                print(f"  message {message.name} ({fields})")
    return 0 if found else 1


if __name__ == "__main__":
    raise SystemExit(main())
