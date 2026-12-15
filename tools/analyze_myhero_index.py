#!/usr/bin/env python3
"""Read-only structural analysis for MyHero Resource.data indexes."""

from __future__ import annotations

import argparse
import collections
import lzma
import struct
import zlib
from pathlib import Path


FOOTER_MAGIC = 0x46503031
INDEX_OFFSET_XOR = 0x0D3D
UNCOMPRESSED_SIZE_XOR = 0x2685
COMPRESSED_SIZE_XOR = 0x2382
RECORD_SIZE = 28


def classify_magic(data: bytes) -> str:
    signatures = (
        (b"OggS", "ogg"),
        (b"DDS ", "dds"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"RIFF", "riff"),
        (b"PK\x03\x04", "zip"),
        (b"<?xml", "xml"),
        (b"<", "xml-ish"),
        (b"MZ", "pe"),
    )
    for signature, label in signatures:
        if data.startswith(signature):
            return label
    return "-"


def decode_index(blob: bytes) -> tuple[int, bytes]:
    if len(blob) < 16:
        raise ValueError("file is too small for footer")
    footer = struct.unpack_from("<4I", blob, len(blob) - 16)
    if footer[3] != FOOTER_MAGIC:
        raise ValueError(f"unexpected footer magic 0x{footer[3]:08x}")
    index_offset = footer[0] ^ INDEX_OFFSET_XOR
    if index_offset + 13 > len(blob) - 16:
        raise ValueError("decoded index offset is outside the package")
    unpacked_size = struct.unpack_from("<I", blob, index_offset)[0] ^ UNCOMPRESSED_SIZE_XOR
    packed_size = struct.unpack_from("<I", blob, index_offset + 4)[0] ^ COMPRESSED_SIZE_XOR
    properties = blob[index_offset + 8 : index_offset + 13]
    if len(properties) != 5:
        raise ValueError("truncated LZMA properties")
    prop0, dict_size = properties[0], int.from_bytes(properties[1:5], "little")
    if prop0 >= 9 * 5 * 5:
        raise ValueError(f"invalid LZMA property byte {prop0}")
    lc = prop0 % 9
    remainder = prop0 // 9
    lp = remainder % 5
    pb = remainder // 5
    payload = blob[index_offset + 13 : index_offset + 13 + packed_size]
    if len(payload) != packed_size:
        raise ValueError("truncated compressed index")
    decoder = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": lp, "pb": pb}],
    )
    decoded = decoder.decompress(payload, max_length=unpacked_size)
    if len(decoded) != unpacked_size:
        raise ValueError(f"decoded index size mismatch: {len(decoded)} != {unpacked_size}")
    return index_offset, decoded


def decode_payload(stored: bytes, expected_size: int) -> bytes:
    if len(stored) == expected_size:
        return stored
    if len(stored) < 6:
        raise ValueError("compressed payload is too short")
    prop0, dict_size = stored[0], int.from_bytes(stored[1:5], "little")
    if prop0 >= 9 * 5 * 5:
        raise ValueError("invalid payload LZMA properties")
    lc = prop0 % 9
    remainder = prop0 // 9
    lp = remainder % 5
    pb = remainder // 5
    decoder = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc, "lp": lp, "pb": pb}],
    )
    result = decoder.decompress(stored[5:], max_length=expected_size)
    if len(result) != expected_size:
        raise ValueError(f"payload size mismatch: {len(result)} != {expected_size}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("package", type=Path)
    parser.add_argument("--rows", type=int, default=12)
    args = parser.parse_args()
    blob = args.package.read_bytes()
    index_offset, decoded = decode_index(blob)
    count = struct.unpack_from("<I", decoded)[0]
    table_end = 4 + count * RECORD_SIZE
    if table_end + 6 != len(decoded):
        raise ValueError(f"unexpected decoded layout: table_end={table_end}, total={len(decoded)}")
    second_count = struct.unpack_from("<I", decoded, table_end)[0]
    trailer = decoded[table_end + 4 :]
    records = list(struct.iter_unpack("<7I", decoded[4:table_end]))

    print(f"package_size={len(blob)} index_offset={index_offset} records={count}")
    print(f"second_count={second_count} trailer={trailer.hex()}")
    print("columns:")
    for column in range(7):
        values = [record[column] for record in records]
        monotonic = sum(a <= b for a, b in zip(values, values[1:]))
        below_data = sum(value < index_offset for value in values)
        print(
            f"  c{column}: min={min(values)} max={max(values)} zero={values.count(0)} "
            f"unique={len(set(values))} nondecreasing={monotonic}/{len(values)-1} "
            f"below_index={below_data}/{len(values)}"
        )

    print("first records:")
    for index, record in enumerate(records[: args.rows]):
        magics = [classify_magic(blob[value : value + 16]) if value < index_offset else "-" for value in record]
        print(f"  {index:4d}: " + " ".join(f"{value:08x}" for value in record) + " magic=" + ",".join(magics))

    print("offset/size hypotheses (valid_bounds, exact_next, within_next):")
    for offset_column in range(7):
        ordered = sorted(enumerate(records), key=lambda pair: pair[1][offset_column])
        for size_column in range(7):
            if size_column == offset_column:
                continue
            valid = sum(record[offset_column] + record[size_column] <= index_offset for record in records)
            exact = 0
            within = 0
            for (_, left), (_, right) in zip(ordered, ordered[1:]):
                end = left[offset_column] + left[size_column]
                exact += end == right[offset_column]
                within += end <= right[offset_column]
            if valid > count * 0.95 or exact > count * 0.25:
                print(f"  off=c{offset_column} size=c{size_column}: {valid}/{count}, {exact}/{count-1}, {within}/{count-1}")

    print("magic hits by candidate column:")
    for column in range(7):
        counter: collections.Counter[str] = collections.Counter()
        examples: list[tuple[int, int, str]] = []
        for record_index, record in enumerate(records):
            value = record[column]
            if value >= index_offset:
                continue
            label = classify_magic(blob[value : value + 16])
            if label != "-":
                counter[label] += 1
                if len(examples) < 8:
                    examples.append((record_index, value, label))
        print(f"  c{column}: {dict(counter)} examples={examples}")

    relation = collections.Counter("equal" if record[3] == record[4] else "smaller" if record[4] < record[3] else "larger" for record in records)
    print(f"size relation c4 vs c3: {dict(relation)}")
    decoded_magic: collections.Counter[str] = collections.Counter()
    failures: list[tuple[int, str]] = []
    checksum_matches = collections.Counter()
    lzma_headers = 0
    for record_index, record in enumerate(records):
        # The engine reads stored_size - 4 bytes from the package and appends
        # the final dword kept in index field c6.  A contiguous stored_size
        # slice therefore steals four bytes from the following package area.
        if record[4] < 4:
            failures.append((record_index, "stored size is less than four"))
            continue
        stored = blob[record[5] : record[5] + record[4] - 4] + struct.pack("<I", record[6])
        if record[3] != record[4] and stored.startswith(b"\x5d\x00\x00\x01\x00"):
            lzma_headers += 1
        try:
            payload = decode_payload(stored, record[3])
        except (EOFError, lzma.LZMAError, ValueError) as error:
            failures.append((record_index, str(error)))
            continue
        decoded_magic[classify_magic(payload[:16])] += 1
        crc_payload = zlib.crc32(payload) & 0xFFFFFFFF
        crc_stored = zlib.crc32(stored) & 0xFFFFFFFF
        adler_payload = zlib.adler32(payload) & 0xFFFFFFFF
        for column in range(3):
            if record[column] == crc_payload:
                checksum_matches[f"c{column}=crc32(payload)"] += 1
            if record[column] == crc_stored:
                checksum_matches[f"c{column}=crc32(stored)"] += 1
            if record[column] == adler_payload:
                checksum_matches[f"c{column}=adler32(payload)"] += 1
    print(f"compressed_lzma_headers={lzma_headers}; decode_failures={len(failures)} examples={failures[:8]}")
    print(f"decoded magic counts={dict(decoded_magic)}")
    print(f"checksum matches={dict(checksum_matches)}")

    print("embedded tail-field trial (exact LZMA output count):")
    for tail_column in range(7):
        success = 0
        for record in records:
            if record[3] == record[4] or record[4] < 4:
                continue
            stored = blob[record[5] : record[5] + record[4] - 4] + struct.pack("<I", record[tail_column])
            try:
                decode_payload(stored, record[3])
                success += 1
            except (EOFError, lzma.LZMAError, ValueError):
                pass
        print(f"  tail=c{tail_column}: {success}/{relation['smaller']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
