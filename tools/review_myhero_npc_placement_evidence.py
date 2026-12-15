"""Recheck NPC placement evidence with a bounded conclusion and all scene records.

No absence of a token, filename, table column or log line proves absence of all
possible encoded data. Keep the original delegate report as a historical input.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_myhero_scene_assets import PairedArchive
from tools.recover_myhero_prepare_room import PeImage, disassemble


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build_report():
    client = ROOT / 'artifacts/myhero_original_baseline_v3'
    inventory_path = ROOT / 'artifacts/reports/myhero_battle_map_inventory_20261130_v2.json'
    delegate_path = ROOT / 'artifacts/reports/deepseek_original_npc_placements_20261201.json'
    inventory = json.loads(inventory_path.read_text(encoding='utf-8'))
    pair = {'Resource.data': inventory['resource_sha256'],
            'Data.index.txt': inventory['data_index_sha256']}
    for name, expected in pair.items():
        if sha((client / name).read_bytes()) != expected:
            raise ValueError('resource identity changed: ' + name)
    archive = PairedArchive(client / 'Resource.data', client / 'Data.index.txt')
    scenes = []
    try:
        for hint in inventory['records']:
            if hint['content_type_hint'] != 'ogre_scene_xml':
                continue
            rid = hint['record_id']
            raw = archive.read_record(archive.records[rid], archive.entries[rid])
            scene = ET.fromstring(raw.decode('utf-8-sig'))
            if scene.tag != 'oe_scene':
                raise ValueError('scene classification mismatch')
            props = scene.findall('entities/entity/properties/property')
            npc_ids = [p.get('NPCID') for p in props if 'NPCID' in p.attrib]
            scenes.append(dict(
                record_id=rid, decoded_sha256=sha(raw),
                names=inventory['verified_resource_names'].get(str(rid), []),
                entity_count=len(scene.findall('entities/entity')),
                npcid_nodes=len(npc_ids), npcid_values=npc_ids,
                type_npc_nodes=sum(p.get('Type', '').lower() == 'npc' for p in props),
            ))
    finally:
        archive.close()
    image = PeImage(client / 'EngineCore.dll')
    anchors = []
    for va, offset in [(0x101e2d38, '0xa'), (0x101e2d46, '0xe')]:
        instruction = disassemble(image, va, 8)[0]
        ok = instruction.mnemonic == 'fld' and offset in instruction.op_str
        anchors.append(dict(va=hex(va), bytes=bytes(instruction.bytes).hex(),
            instruction=instruction.mnemonic + ' ' + instruction.op_str, ok=ok))
    if not all(x['ok'] for x in anchors):
        raise ValueError('NPC X/Z consumer anchors changed')
    counts = dict(scene_records=len(scenes),
        unnamed_scene_records=sum(not x['names'] for x in scenes),
        entity_count=sum(x['entity_count'] for x in scenes),
        npcid_nodes=sum(x['npcid_nodes'] for x in scenes),
        type_npc_nodes=sum(x['type_npc_nodes'] for x in scenes))
    if counts['scene_records'] != 168 or counts['npcid_nodes'] != 7:
        raise ValueError('scene census changed; review the new source')
    return dict(schema_version=1, kind='coordinator_review_of_npc_placement_evidence',
        source_pair=pair, source_inventory_sha256=sha(inventory_path.read_bytes()),
        delegate_report_sha256=sha(delegate_path.read_bytes()),
        delegate_report=str(delegate_path.relative_to(ROOT)),
        counts=counts, scene_records=scenes, xz_consumer_anchors=anchors,
        verified_conclusion=(
            'No complete original battlefield NPC spawn set was identified in the '
            'audited scene XML, recovered table schemas or searched literal forms. '
            'The known 04/05 path consumes server-provided NPC X/Z coordinates.'),
        original_layout_recovered=False,
        corrections=[
            'The delegate expands112 named scenes; this review checks all168 identified '
            'scene records, including56 with unresolved filenames.',
            'The seven NPCID properties occur in square.osm. This establishes that '
            'specific property channel, not uniqueness of every possible client loader.',
            'The log regex counts static building-load messages. It is not a census '
            'of dynamic NPC creation and cannot negate observed native actors.',
            'The captured client logs are local compatibility sessions, not official '
            'server traffic or a reference distribution.',
            'Searching selected coordinate-like column names or NPC tokens cannot '
            'exclude unnamed, encoded, differently named or unsupported formats.',
            'Official-archive prefix checks supplemented with repaired paired tails '
            'are not independent original-byte confirmation for undecoded suffixes.',
            'Few hardcoded scene filenames do not exclude map-id or mode-specific code.',
        ],
        retained_calibration_sources=[
            'artifacts/reports/myhero_user_landmarks_20261201.json',
            'artifacts/reports/myhero_npc_layout_rejected_20261201.json',
            'artifacts/reports/myhero_npc_native_ground_20261201.json',
        ],
        limits=[
            'This is a bounded scan, not a proof that no client bytes can encode a placement.',
            'User-memory marks identify standing points, not authenticated official pivots.',
            'Remaining test placements, ore count, spacing and orientation stay unresolved.',
            'No live layout, client, server process or database is modified.',
        ])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('refusing to overwrite evidence')
    report = build_report()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as target:
        json.dump(report, target, ensure_ascii=True, indent=2)
        target.write('\n')
    print(json.dumps(dict(counts=report['counts'],
        original_layout_recovered=False, anchors_ok=True)))


if __name__ == '__main__':
    main()
