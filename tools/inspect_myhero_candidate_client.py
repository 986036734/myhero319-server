#!/usr/bin/env python3
"""Read-only inventory of a supplied candidate client; writes derived evidence only.

Does not run the PE, access configured URLs, inspect unrelated directories, or
load Windows DLLs from the candidate. PE metadata is not proof of game identity.
"""
from __future__ import annotations

import argparse
import collections
import configparser
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import struct


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PE:
    def __init__(self, data: bytes):
        self.b = data
        self.nt = self.u32(0x3c)
        if data[self.nt:self.nt + 4] != b'PE\0\0':
            raise ValueError('Invalid PE signature')
        self.coff = self.nt + 4
        self.op = self.coff + 20
        self.magic = self.u16(self.op)
        if self.magic not in (0x10b, 0x20b):
            raise ValueError('Unsupported optional header')
        self.wide = self.magic == 0x20b
        self.base = self.u64(self.op + 24) if self.wide else self.u32(self.op + 28)
        self.dir_off = self.op + (112 if self.wide else 96)
        self.header_size = self.u32(self.op + 60)
        self.sections = []
        start = self.op + self.u16(self.coff + 16)
        for i in range(self.u16(self.coff + 2)):
            q = start + 40 * i
            self.sections.append({
                'name': data[q:q + 8].rstrip(b'\0').decode('ascii', 'replace'),
                'virtual_size': self.u32(q + 8), 'rva': self.u32(q + 12),
                'raw_size': self.u32(q + 16), 'raw_offset': self.u32(q + 20),
                'characteristics': hex(self.u32(q + 36)),
            })

    def u16(self, p): return struct.unpack_from('<H', self.b, p)[0]
    def u32(self, p): return struct.unpack_from('<I', self.b, p)[0]
    def u64(self, p): return struct.unpack_from('<Q', self.b, p)[0]

    def directory(self, i):
        return struct.unpack_from('<II', self.b, self.dir_off + i * 8)

    def off(self, rva):
        if 0 <= rva < self.header_size:
            return rva
        for s in self.sections:
            delta = rva - s['rva']
            if 0 <= delta < s['raw_size']:
                return s['raw_offset'] + delta
        raise ValueError(f'Unmapped RVA {rva:#x}')

    def z(self, p):
        return self.b[p:self.b.index(b'\0', p)].decode('ascii', 'replace')

    def imports(self):
        rva, _ = self.directory(1)
        if not rva: return []
        d = self.off(rva)
        result = []
        for _ in range(512):
            desc = struct.unpack_from('<5I', self.b, d)
            if not any(desc): break
            original, _, _, name_rva, first = desc
            functions = []
            t = self.off(original or first)
            width = 8 if self.wide else 4
            for k in range(20000):
                v = self.u64(t + width * k) if self.wide else self.u32(t + width * k)
                if not v: break
                ordinal = v & (1 << (width * 8 - 1))
                functions.append({
                    'name': '#' + str(v & 0xffff) if ordinal else self.z(self.off(v) + 2),
                    'iat_rva': first + width * k,
                    'iat_va': hex(self.base + first + width * k),
                })
            result.append({'dll': self.z(self.off(name_rva)), 'functions': functions})
            d += 20
        else: raise ValueError('Import descriptor budget exceeded')
        return result

    def resources(self):
        rva, _ = self.directory(2)
        if not rva: return []
        root = self.off(rva)
        found = []
        visited = set()

        def node_label(v):
            if not v & 0x80000000: return v
            p = root + (v & 0x7fffffff)
            n = self.u16(p)
            return self.b[p + 2:p + 2 + 2 * n].decode('utf-16le')

        def walk(rel, path):
            if len(path) > 3 or rel in visited: raise ValueError('Invalid resource tree')
            visited.add(rel)
            p = root + rel
            count = self.u16(p + 12) + self.u16(p + 14)
            if count > 16384: raise ValueError('Resource entry budget exceeded')
            for i in range(count):
                q = p + 16 + 8 * i
                key, target = struct.unpack_from('<II', self.b, q)
                part = path + [node_label(key)]
                if target & 0x80000000:
                    walk(target & 0x7fffffff, part)
                else:
                    leaf = root + target
                    address, size, cp, reserved = struct.unpack_from('<4I', self.b, leaf)
                    offset = self.off(address)
                    payload = self.b[offset:offset + size]
                    if len(payload) != size: raise ValueError('Resource payload truncated')
                    found.append({'path': part, 'rva': address, 'offset': offset,
                                  'size': size, 'code_page': cp, 'sha256': sha(payload)})
        walk(0, [])
        return found


def decode_version(data):
    result = []

    def walk(start, limit, parents):
        if start + 6 > limit: return
        length, vlen, kind = struct.unpack_from('<HHH', data, start)
        if length < 6 or start + length > limit: return
        stop = start + length
        q = start + 6
        end = q
        while end + 2 <= stop and data[end:end + 2] != b'\0\0': end += 2
        key = data[q:end].decode('utf-16le', 'replace')
        value_start = (end + 2 + 3) & ~3
        value_bytes = vlen * 2 if kind == 1 else vlen
        value = data[value_start:min(value_start + value_bytes, stop)]
        if kind == 1 and vlen:
            result.append({'path': parents + [key], 'value': value.decode('utf-16le', 'replace').rstrip('\0')})
        elif key == 'VS_VERSION_INFO' and len(value) >= 52:
            fixed = struct.unpack_from('<13I', value)
            result.append({'path': [key, 'fixed_file_info'], 'signature': hex(fixed[0]),
                           'file_version': [fixed[2] >> 16, fixed[2] & 65535, fixed[3] >> 16, fixed[3] & 65535],
                           'product_version': [fixed[4] >> 16, fixed[4] & 65535, fixed[5] >> 16, fixed[5] & 65535]})
        child = (value_start + value_bytes + 3) & ~3
        while child + 6 <= stop:
            n = struct.unpack_from('<H', data, child)[0]
            if n < 6: break
            walk(child, stop, parents + [key])
            child = (child + n + 3) & ~3
    walk(0, len(data), [])
    return result


PATTERN = re.compile(r'https?://|gm99|wuju|zwj|fkys|MyHero|EngineCore|Resource\.data|Data\.index|lander|GamePath|InstallPath|uninst|\.ini|\.exe|\.swf|Software\\|InstallLocation|DisplayName', re.I)


def literal_strings(data):
    found = []
    for match in re.finditer(rb'[\x20-\x7e]{4,}', data):
        value = match.group().decode('ascii')
        if PATTERN.search(value):
            found.append({'offset': match.start(), 'encoding': 'ascii', 'text': value})
    for alignment in (0, 1):
        for match in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data[alignment:]):
            value = match.group().decode('utf-16le')
            if PATTERN.search(value):
                found.append({'offset': alignment + match.start(), 'encoding': 'utf-16le', 'text': value})
    return sorted(found, key=lambda x: (x['offset'], x['encoding']))


def inspect_file(path, root, output):
    before = path.stat()
    data = path.read_bytes()
    result = {'relative_path': str(path.relative_to(root)), 'size': len(data),
              'sha256': sha(data), 'mtime_ns': before.st_mtime_ns}
    if data[:2] == b'MZ':
        pe = PE(data)
        resources = pe.resources()
        stamp = pe.u32(pe.coff + 4)
        sec_end = max([pe.header_size] + [s['raw_offset'] + s['raw_size'] for s in pe.sections])
        cert_off, cert_size = pe.directory(4)
        result['pe'] = {
            'machine': hex(pe.u16(pe.coff)), 'optional_header_magic': hex(pe.magic),
            'coff_timestamp_utc_untrusted': dt.datetime.fromtimestamp(stamp, dt.timezone.utc).isoformat(),
            'image_base': hex(pe.base), 'entry_rva': hex(pe.u32(pe.op + 16)),
            'subsystem': pe.u16(pe.op + 68), 'sections': pe.sections,
            'imports': pe.imports(), 'resources': resources,
            'certificate_table': {'offset': cert_off, 'bytes': cert_size, 'signature_validated': False},
            'post_section_bytes': len(data) - sec_end,
            'literal_candidates': literal_strings(data),
            'resource_type_counts': dict(collections.Counter(str(r['path'][0]) for r in resources)),
            'version_blocks': [], 'string_tables': [], 'manifests': [],
        }
        for resource in resources:
            payload = data[resource['offset']:resource['offset'] + resource['size']]
            typ, name, lang = resource['path']
            if typ == 16:
                result['pe']['version_blocks'].append({'resource': resource['path'], 'values': decode_version(payload)})
            elif typ == 6:
                q = 0
                for i in range(16):
                    n = struct.unpack_from('<H', payload, q)[0]; q += 2
                    text = payload[q:q + 2 * n].decode('utf-16le'); q += 2 * n
                    if text: result['pe']['string_tables'].append({'id': (int(name) - 1) * 16 + i, 'language': lang, 'text': text})
            elif typ == 24:
                result['pe']['manifests'].append({'resource': resource['path'], 'text': payload.decode('utf-8-sig', 'replace').rstrip('\0')})
            if typ == 'PNG' and payload.startswith(b'\x89PNG\r\n\x1a\n'):
                target = output / 'embedded' / f'{path.stem}_PNG_{name}_{lang}.png'
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                resource['derived_path'] = str(target)
    elif path.suffix.lower() in ('.ini', '.cfg', '.txt', '.xml'):
        encoding = 'utf-8-sig'
        try: text = data.decode(encoding)
        except UnicodeDecodeError:
            encoding = 'gb18030'; text = data.decode(encoding)
        result['text'] = {'encoding': encoding, 'content': text}
        if path.suffix.lower() == '.ini':
            cfg = configparser.ConfigParser(interpolation=None)
            cfg.optionxform = str
            cfg.read_string(text)
            result['ini_sections'] = {s: dict(cfg[s]) for s in cfg.sections()}
    after = path.stat()
    result['stable_during_read'] = before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns
    if not result['stable_during_read']: raise ValueError(f'File changed while read: {path.name}')
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, required=True)
    ap.add_argument('--output-dir', type=Path, required=True)
    args = ap.parse_args()
    root = args.root.resolve(strict=True)
    output = args.output_dir.resolve()
    if output == root or root in output.parents:
        raise ValueError('Derived output must be outside the supplied source directory')
    output.mkdir(parents=True, exist_ok=True)
    files, skipped = [], []
    # Do not follow links/junctions outside the explicitly authorized directory.
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or (hasattr(path, 'is_junction') and path.is_junction()):
            skipped.append(str(path)); continue
        if not path.is_file(): continue
        resolved = path.resolve(strict=True)
        if root not in resolved.parents:
            skipped.append(str(path)); continue
        files.append(inspect_file(path, root, output))
    report = {
        'schema_version': 1, 'kind': 'candidate_client_read_only_inventory',
        'root': str(root), 'generated_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'file_count': len(files), 'total_bytes': sum(f['size'] for f in files),
        'files': files, 'skipped_links_or_out_of_root': skipped,
        'coverage': {'file_inventory': 'all_regular_files_beneath_explicit_root',
                     'pe_resources': 'all_mapped_resource_leaves',
                     'strings': 'filtered_ascii_and_ascii_subset_utf16_literals_only',
                     'native_code': 'not_decompiled_by_this_script',
                     'network': 'not_accessed', 'target_execution': False},
        'identity_caution': 'Directory and executable names, resource language IDs, version strings and timestamps do not independently prove game/region/version identity.',
    }
    dest = output / 'inventory.json'
    dest.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'report': str(dest), 'files': len(files), 'bytes': report['total_bytes'],
                      'all_stable': all(x['stable_during_read'] for x in files)}, ensure_ascii=True))


if __name__ == '__main__':
    main()
