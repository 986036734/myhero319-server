"""Validate a local original-resource/index pair before serving its index.

The index may be reconstructed. These checks establish container consistency
and decoder acceptance, not original content authenticity or playability.
"""
from __future__ import annotations

import configparser
import io
import lzma
from pathlib import Path
import struct
import zlib

from tools import extract_myhero_resources as emr
from tools.build_myhero_data_index import parse_data_index


def load_update_assets(client: Path, index_path: Path) -> dict:
    client = client.resolve(strict=True)
    blob = index_path.read_bytes()
    parsed = parse_data_index(blob, strict_exact_length=True)
    source = client / "Resource.data"
    with source.open("rb") as stream:
        info, records, _ = emr.parse_archive_index(stream, source)
        # parse_archive_index exposes CRC/layout diagnostics instead of rejecting
        # all of them, so check those explicitly before publishing the index.
        if not info.index_crc32_ok or not info.layout_contiguous or not info.c0_strictly_ascending:
            raise ValueError("Resource.data index CRC/order/layout is invalid")
        entries = parsed.document.entries
        if not records or len(records) != len(entries):
            raise ValueError("Resource.data and Data.index.txt record counts differ")
        compressed = 0
        eos_streams = 0
        for record, entry in zip(records, entries):
            expected = (record.c0_key_hi, record.c1_key_lo, record.c2_crc32,
                        record.c3_uncompressed_size, record.c4_logical_stored_size,
                        record.c5_payload_offset, record.c6_reserved)
            actual = (entry.c0, entry.c1, entry.c2, entry.c3, entry.c4, entry.c5, entry.c6)
            if actual != expected:
                raise ValueError(f"Record {record.record_id}: external/internal c0..c6 mismatch")
            stream.seek(record.c5_payload_offset - 16)
            header = stream.read(16)
            expected_header = struct.pack("<4I", 0x71757965,
                record.c0_key_hi ^ 0x71757965, record.c1_key_lo ^ 0x31303240,
                record.c2_crc32 ^ 0x746f6d2e)
            if header != expected_header:
                raise ValueError(f"Record {record.record_id}: block header mismatch")
            payload = stream.read(record.disk_payload_size)
            if len(payload) != record.disk_payload_size or zlib.crc32(payload) != record.c2_crc32:
                raise ValueError(f"Record {record.record_id}: disk payload CRC32 mismatch")
            complete = payload + struct.pack("<I", entry.tail4)
            if record.is_compressed:
                try:
                    emr.decompress_lzma1_alone_known_size(complete, record.c3_uncompressed_size)
                except (ValueError, lzma.LZMAError):
                    # Existing experimental packages use an EOS-terminated raw
                    # stream. The native engine has already loaded these; known-
                    # size FORMAT_ALONE alone rejects that valid alternative.
                    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW,
                        filters=[emr.parse_lzma1_props(complete[:5])])
                    try:
                        decoded = decoder.decompress(complete[5:],
                            max_length=record.c3_uncompressed_size + 1)
                    except lzma.LZMAError as exc:
                        raise ValueError(f"Record {record.record_id}: candidate tail fails decompression") from exc
                    if (len(decoded) != record.c3_uncompressed_size or not decoder.eof
                            or decoder.unused_data):
                        raise ValueError(f"Record {record.record_id}: incomplete or oversized LZMA stream")
                    eos_streams += 1
                compressed += 1
            elif len(complete) != record.c3_uncompressed_size:
                raise ValueError(f"Record {record.record_id}: stored length mismatch")
    server_list = configparser.ConfigParser(interpolation=None)
    server_list.optionxform = str
    server_list.read_string((client / "ServerList.txt").read_bytes().decode("gb18030"))
    if not server_list.has_section("Version"):
        server_list.add_section("Version")
    # Native sscanf reads this field using %x, not decimal.
    checksum = f"{zlib.crc32(blob):08x}"
    server_list.set("Version", "CRC", checksum)
    output = io.StringIO()
    server_list.write(output, space_around_delimiters=False)
    return {"index": blob, "server_list": output.getvalue().replace("\n", "\r\n").encode("gb18030"),
            "crc_hex": checksum, "record_count": len(records), "compressed_verified": compressed, "eos_terminated_streams": eos_streams,
            "authenticated_original": False, "playable_claim": False}
