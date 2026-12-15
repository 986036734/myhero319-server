"""Candidate-choice constraints and real local update HTTP behavior."""
from dataclasses import replace
import http.client
import lzma
from pathlib import Path
import struct
import tempfile
import shutil
import threading
import unittest
import zlib

from tools.build_myhero_data_index import DataIndexDocument, DataIndexEntry, encode_data_index
from tools.myhero_original_probe import SERVER_LIST, make_http_server
from tools.myhero_update_assets import load_update_assets
from tools.patch_myhero_available_resources import patch_package
from tools.select_myhero_tail_candidates import evaluate_payload, select_candidates


def make_pair(root, payload=b'<shapes />\r\n', *, compressed=False):
    logical = payload
    if compressed:
        payload = bytes.fromhex('5d00000100') + lzma.compress(payload, format=lzma.FORMAT_RAW,
            filters=[{'id': lzma.FILTER_LZMA1, 'dict_size': 65536, 'lc': 3, 'lp': 0, 'pb': 2}])
    body = payload[:-4]
    crc = zlib.crc32(body)
    entry = DataIndexEntry(1, 2, crc, len(logical), len(payload), 16, 0,
                          int.from_bytes(payload[-4:], 'little'), group_id=0, flag_a=0, flag_b=0)
    header = struct.pack('<4I', 0x71757965, 1 ^ 0x71757965, 2 ^ 0x31303240, crc ^ 0x746f6d2e)
    index_raw = struct.pack('<I7II', 1, 1, 2, crc, len(logical), len(payload), 16, 0, 0) + b'\0\0'
    offset = len(header) + len(body)
    resource = header + body + struct.pack('<II', len(index_raw) ^ 0x2685, len(index_raw) ^ 0x2382) + index_raw
    resource += struct.pack('<4I', offset ^ 0xd3d, zlib.crc32(index_raw), 0, 0x46503031)
    (root / 'Resource.data').write_bytes(resource)
    (root / 'ServerList.txt').write_bytes(SERVER_LIST)
    doc = DataIndexDocument(entries=(entry,))
    blob, _ = encode_data_index(doc)
    path = root / 'candidate.index'
    path.write_bytes(blob)
    return path, doc


class CandidateSelectionTests(unittest.TestCase):
    def test_format_selection_does_not_invent_missing_code(self):
        good = b'function demo()\r\n print(1)\r\nend'
        bad = good[:-1] + b'e'
        choice = select_candidates([
            {'tail4_hex': '01020304', 'payload': good},
            {'tail4_hex': '05060708', 'payload': bad}], 'lua')
        self.assertEqual(choice['method'], 'format_unique')
        self.assertEqual(choice['selected']['tail4_hex'], ['01020304'])
        self.assertFalse(choice['authenticated_original'])

    def test_encoder_model_is_opt_in_and_labeled(self):
        candidates = [{'tail4_hex': '01020304', 'payload': b'x = 1', 'encoder_model_match': True},
                      {'tail4_hex': '05060708', 'payload': b'x = 2', 'encoder_model_match': False}]
        self.assertEqual(select_candidates(candidates, 'lua')['status'], 'unresolved')
        self.assertEqual(select_candidates(candidates, 'lua', allow_encoder_model=True)['method'],
                         'encoder_model_unique')

    def test_comment_and_whitespace_only_lua_alternatives(self):
        candidates = [{'tail4_hex': '01020304', 'payload': b'function x()\r\n return 1\r\nend\r\n'},
                      {'tail4_hex': '05060708', 'payload': b'function x() return 1 end -- comment'}]
        result = select_candidates(candidates, 'lua')
        self.assertEqual(result['method'], 'lua_token_equivalent')
        self.assertFalse(result['authenticated_original'])

    def test_same_plaintext_retains_all_tails(self):
        candidates = [{'tail4_hex': h, 'payload': b'return 1'} for h in ('01020304', '05060708')]
        choice = select_candidates(candidates, 'lua')
        self.assertEqual(choice['decoder_candidate_count'], 1)
        self.assertEqual(len(choice['selected']['tail4_hex']), 2)

    def test_tblx_encoding_metadata_and_exact_bounds(self):
        xml = b'<?xml version="1.0" encoding="utf-16"?><output />'
        payload = struct.pack('<4s5I', b'tblx', 1, 65001, 2, 3, len(xml)) + b'abxyz' + xml
        self.assertEqual(evaluate_payload(payload, 'tblx')['verdict'], 'valid')
        self.assertEqual(evaluate_payload(payload[:-1], 'tblx')['verdict'], 'invalid')

    def test_png_crc_constraints(self):
        def chunk(kind, body):
            return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body))
        png = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 6, 0, 0, 0))
        png += chunk(b'IDAT', zlib.compress(b'\0\0\0\0\0')) + chunk(b'IEND', b'')
        self.assertEqual(evaluate_payload(png, 'png')['verdict'], 'valid')
        self.assertEqual(evaluate_payload(png[:-1] + bytes([png[-1] ^ 1]), 'png')['verdict'], 'invalid')

    def test_unknown_formats_and_invalid_lua_are_not_silently_accepted(self):
        self.assertEqual(evaluate_payload(b'not parsed', 'unknown')['verdict'], 'unknown')
        result = select_candidates([{'tail4_hex':'00000000', 'payload':b'function x('}], 'lua')
        self.assertEqual(result['status'], 'unresolved')


class UpdateAssetTests(unittest.TestCase):
    def test_package_mismatch_and_disk_corruption_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, doc = make_pair(root)
            assets = load_update_assets(root, path)
            self.assertEqual(assets['record_count'], 1)
            self.assertFalse(assets['playable_claim'])
            wrong, _ = encode_data_index(replace(doc, entries=(replace(doc.entries[0], c2=123),)))
            path.write_bytes(wrong)
            with self.assertRaisesRegex(ValueError, 'c0..c6 mismatch'):
                load_update_assets(root, path)
            make_pair(root)
            resource = bytearray((root / 'Resource.data').read_bytes())
            resource[16] ^= 1
            (root / 'Resource.data').write_bytes(resource)
            with self.assertRaisesRegex(ValueError, 'CRC32 mismatch'):
                load_update_assets(root, path)

    def test_eos_terminated_existing_assets_and_invalid_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, doc = make_pair(root, b"abcd" * 200, compressed=True)
            assets = load_update_assets(root, path)
            self.assertEqual(assets['eos_terminated_streams'], 1)
            wrong, _ = encode_data_index(replace(doc, entries=(replace(doc.entries[0], tail4=0x12345678),)))
            path.write_bytes(wrong)
            with self.assertRaises(ValueError):
                load_update_assets(root, path)

    def test_explicit_patch_rebuilds_matching_pair_and_preserves_source(self):
        artifacts = Path(__file__).resolve().parent.parent / 'artifacts'
        with tempfile.TemporaryDirectory(prefix='myhero_patch_test_', dir=artifacts) as directory:
            root = Path(directory)
            index, _ = make_pair(root)
            original = (root / 'Resource.data').read_bytes()
            output = root / 'patched'
            payload = b'<shapes><shape /></shapes>'
            report = patch_package(root / 'Resource.data', index, {0: (payload, 'explicit_test')}, output)
            self.assertEqual(report['payloads_replaced'], 1)
            self.assertFalse(report['playable_claim'])
            shutil.copyfile(root / 'ServerList.txt', output / 'ServerList.txt')
            self.assertEqual(load_update_assets(output, output / 'Data.index.txt')['record_count'], 1)
            self.assertEqual((root / 'Resource.data').read_bytes(), original)
            from tools.build_myhero_data_index import parse_data_index
            entry = parse_data_index((output / 'Data.index.txt').read_bytes()).document.entries[0]
            rebuilt = (output / 'Resource.data').read_bytes()[entry.c5:entry.c5 + entry.c4 - 4]
            self.assertEqual(rebuilt + struct.pack('<I', entry.tail4), payload)
            self.assertFalse((output / 'INCOMPLETE.txt').exists())
            with self.assertRaises(FileExistsError):
                patch_package(root / 'Resource.data', index, {0: (payload, 'explicit_test')}, output)

    def test_empty_index_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, _ = make_pair(root)
            blob, _ = encode_data_index(DataIndexDocument())
            path.write_bytes(blob)
            with self.assertRaisesRegex(ValueError, 'record counts differ'):
                load_update_assets(root, path)

    def test_http_serves_frozen_index_and_matching_hex_crc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, _ = make_pair(root)
            expected = path.read_bytes()
            with make_http_server(root, 0, data_index=path) as server:
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    def request(method, route):
                        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                        try:
                            connection.request(method, route)
                            response = connection.getresponse()
                            return response.status, response.read(), dict(response.getheaders())
                        finally:
                            connection.close()
                    path.write_bytes(b'modified after bind')
                    status, body, headers = request('GET', '/cp5/Data.index.txt')
                    self.assertEqual((status, body), (200, expected))
                    self.assertEqual(headers['Content-Type'], 'application/octet-stream')
                    status, body, headers = request('HEAD', '/cp5/Data.index.txt')
                    self.assertEqual((status, body), (200, b''))
                    self.assertEqual(int(headers['Content-Length']), len(expected))
                    status, body, _ = request('GET', '/cp5/ServerList.txt')
                    self.assertEqual(status, 200)
                    self.assertIn(f'CRC={zlib.crc32(expected):08x}'.encode(), body)
                    self.assertEqual((root / 'ServerList.txt').read_bytes(), SERVER_LIST)
                    for route in ('/cp5/../candidate.index', '/candidate.index', '/cp5/Resource.data'):
                        self.assertEqual(request('GET', route)[0], 404)
                finally:
                    server.shutdown()
                    thread.join(3)

    def test_default_still_has_no_index_and_uses_existing_server_list(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'ServerList.txt').write_bytes(SERVER_LIST)
            with make_http_server(root, 0) as server:
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                    try:
                        conn.request('GET', '/cp5/Data.index.txt')
                        response = conn.getresponse()
                        self.assertEqual(response.status, 404)
                        response.read()
                    finally:
                        conn.close()
                finally:
                    server.shutdown()
                    thread.join(3)


if __name__ == '__main__':
    unittest.main()
