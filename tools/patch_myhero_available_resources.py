"""Make a disposable package by replacing explicit payloads in an available pair.

Unchanged resource blocks are copied byte-for-byte. No heuristic repairs are
performed. This produces an experimental test package, not an original archive.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct
from typing import Any
import zlib

from tools import extract_myhero_resources as emr
from tools.build_myhero_data_index import DataIndexEntry, encode_data_index, expected_chunk_count, parse_data_index

WORKSPACE = Path(__file__).resolve().parent.parent


def patch_package(resource: Path, data_index: Path, overrides: dict[int, tuple[bytes, str]],
                  output: Path) -> dict[str, Any]:
    resource = resource.resolve(strict=True)
    data_index = data_index.resolve(strict=True)
    output = output.resolve()
    if (WORKSPACE / 'artifacts') not in output.parents or output in resource.parents or output in data_index.parents:
        raise ValueError('Output must be a new artifacts subdirectory, separate from inputs')
    if output.exists():
        raise FileExistsError(f'Output already exists: {output}')
    parsed = parse_data_index(data_index.read_bytes(), strict_exact_length=True)
    with resource.open('rb') as source:
        info, records, _ = emr.parse_archive_index(source, resource)
        if not info.index_crc32_ok or not info.layout_contiguous or not info.c0_strictly_ascending:
            raise ValueError('Invalid source archive layout/order/CRC')
        if len(records) != len(parsed.document.entries):
            raise ValueError('Source record counts differ')
        if not overrides or any(type(i) is not int or i < 0 or i >= len(records) for i in overrides):
            raise ValueError('Provide nonempty overrides using valid record IDs')
        for index, (payload, evidence) in overrides.items():
            if not isinstance(payload, bytes) or len(payload) < 4 or not evidence:
                raise ValueError(f'Invalid explicit override for record {index}')
        # Failures leave a labeled partial directory for inspection, never an
        # apparently complete manifest. No recursive cleanup touches inputs.
        output.mkdir()
        (output / 'INCOMPLETE.txt').write_text('Assembly has not completed. Do not run this package.\n')
        fixed = []
        changes = []
        source_sha = hashlib.sha256()
        source.seek(0)
        for block in iter(lambda: source.read(1 << 20), b''):
            source_sha.update(block)
        with (output / 'Resource.data').open('xb') as target:
            for record, entry in zip(records, parsed.document.entries):
                values = (record.c0_key_hi, record.c1_key_lo, record.c2_crc32,
                          record.c3_uncompressed_size, record.c4_logical_stored_size,
                          record.c5_payload_offset, record.c6_reserved)
                if values != (entry.c0, entry.c1, entry.c2, entry.c3, entry.c4, entry.c5, entry.c6):
                    raise ValueError(f'Record {record.record_id}: source index mismatch')
                source.seek(record.c5_payload_offset - 16)
                original_header = source.read(16)
                disk = source.read(record.disk_payload_size)
                expected_header = struct.pack('<4I', 0x71757965, entry.c0 ^ 0x71757965,
                                              entry.c1 ^ 0x31303240, entry.c2 ^ 0x746f6d2e)
                if original_header != expected_header or zlib.crc32(disk) != entry.c2:
                    raise ValueError(f'Record {record.record_id}: bad original block')
                if record.record_id in overrides:
                    payload, evidence = overrides[record.record_id]
                    disk = payload[:-4]
                    entry = replace(entry, c2=zlib.crc32(disk), c3=len(payload), c4=len(payload),
                                    tail4=int.from_bytes(payload[-4:], 'little'),
                                    chunk_meta=(0,) * expected_chunk_count(len(payload)))
                    changes.append({'record_id': record.record_id,
                        'key': f'{entry.c0:08x}:{entry.c1:08x}', 'evidence': evidence,
                        'payload_sha256': hashlib.sha256(payload).hexdigest(), 'size': len(payload)})
                entry = replace(entry, c5=target.tell() + 16)
                target.write(struct.pack('<4I', 0x71757965, entry.c0 ^ 0x71757965,
                                         entry.c1 ^ 0x31303240, entry.c2 ^ 0x746f6d2e))
                target.write(disk)
                fixed.append(entry)
            internal = struct.pack('<I', len(fixed)) + b''.join(
                struct.pack('<7I', entry.c0, entry.c1, entry.c2, entry.c3, entry.c4, entry.c5, entry.c6)
                for entry in fixed) + struct.pack('<I', 0) + b'\0\0'
            offset = target.tell()
            target.write(struct.pack('<II', len(internal) ^ emr.INDEX_UNCOMP_XOR,
                                     len(internal) ^ emr.INDEX_COMP_XOR))
            target.write(internal)
            target.write(struct.pack('<4I', offset ^ emr.INDEX_OFFSET_XOR, zlib.crc32(internal), 0, emr.FOOTER_MAGIC))
        document = replace(parsed.document, entries=tuple(fixed))
        blob, _ = encode_data_index(document)
        if parse_data_index(blob, strict_exact_length=True).document != document:
            raise ValueError('New external index does not round-trip')
        with (output / 'Data.index.txt').open('xb') as stream:
            stream.write(blob)
        report = {'purpose': 'minimum-client-runtime-probe', 'experimental': True,
                  'playable_claim': False, 'source_resource': str(resource),
                  'source_resource_sha256': source_sha.hexdigest(), 'record_count': len(fixed),
                  'payloads_replaced': len(changes), 'unchanged_payloads': len(fixed) - len(changes),
                  'version_crc_hex': f'{zlib.crc32(blob):08x}', 'changes': changes,
                  'metadata_note': 'Existing group/flag/map metadata retained; changed chunk words use placeholders.'}
        with (output / 'manifest.json').open('x', encoding='utf-8') as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
        (output / 'INCOMPLETE.txt').unlink()
        return report
