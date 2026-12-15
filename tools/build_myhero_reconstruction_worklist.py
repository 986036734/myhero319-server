"""Route existing resource/code evidence into six bounded reconstruction lanes.

This is a passive coordination ledger, not a scheduler. Static references,
imports and absent log lines do not establish runtime execution or dead code.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / 'artifacts/reports/myhero_feature_resource_coverage_20261201.json'

LANES = [
    dict(id='D1', provider='DeepSeek', title='资源发现、技能特效和材质消费',
         stage='running', task='68ea4793-5d61-4db2-9b13-9995f78dfed8',
         first_delivery='注册与查找链、运行时观察点；随后按实际受影响资源修复加载缺口',
         gap_ids=['G-INDEX-NONAMES','G-EFFECT-ONE','G-SCRIPT-NOT-PARSED',
                  'G-NAME-RESOLUTION','G-MATERIAL-COMPILE','G-ICON-SKINS','G-UI-SKIN-COVERAGE']),
    dict(id='D2', provider='DeepSeek', title='全地图、场景对象和房间列表接线',
         stage='running', task='19a0eed4-9d79-40f5-82c2-1be18d28ffef',
         first_delivery='原版画面参考与布点校准；随后按地图配置接线房间列表和地图选择',
         gap_ids=['G-NPC-PLACEMENT','G-MAP-ONE','G-ROOM-PROVISIONAL','G-SCENEOBJ']),
    dict(id='D3', provider='DeepSeek', title='采矿、砍树、资源搬运与建筑升级',
         stage='pending_not_launched', depends_on=['G1 ground-item API'],
         first_delivery='工人攻击矿石或树木、节点状态与产出的一条可测试服务端流程',
         gap_ids=['G-GATHER']),
    dict(id='G1', provider='Gemini4Hydrogen', title='地面武器、拾取、职业与战斗切换',
         stage='running', task='9af14d6d-c069-4489-827d-c6bf86fb865c',
         first_delivery='长刀与斧头的生成、拾取、移除、职业/武器/技能切换协议及代码',
         gap_ids=['G-COMBAT-PROVISIONAL','G-SETTLEMENT']),
    dict(id='G2', provider='Gemini4Hydrogen', title='背包、装备、商城物品与外观操作',
         stage='pending_not_launched', depends_on=[],
         first_delivery='先打通装备/卸下与重登恢复，再处理使用、出售、整理及VIP/名牌',
         gap_ids=['G-ITEM-ACTIONS','G-VIP','G-WALLET-VISUAL']),
    dict(id='G3', provider='Gemini4Hydrogen', title='任务、排行、签到奖励与魔盒状态',
         stage='pending_not_launched', depends_on=[],
         first_delivery='先闭环本地LoginSignReward签到领取，再按独立小任务恢复其余接口',
         gap_ids=['G-QUEST-DATA','G-RANK-DATA','G-SIGNIN-STUB','G-USERREWARD','G-MAGICBOX-DATA']),
]

CATEGORY_OWNER = {
    'bootstrap_runtime':'D1', 'shared_fx':'D1', 'unresolved':'D1',
    'battle_map_environment':'D2', 'scene_template':'D2', 'prepare_room':'D2',
    'lobby_square':'D2', 'gather_build':'D3', 'battle_combat':'G1',
    'inventory_equip':'G2', 'shop_mall':'G2', 'magicbox':'G3',
    'quest_task':'G3', 'ranking':'G3', 'reward_signin':'G3',
    'ui_media_audio':'G3', 'login_server_select':'ROOT',
    'character_create_select':'ROOT', 'dev_tooling':'ROOT',
}


def route(record):
    features = set(record.get('features', []))
    if features & {'magicbox','quest_task','ranking','reward_signin'}:
        return 'G3', 'existing feature-consumer evidence'
    if record['type'] == 'shapes_xml':
        return 'D2', 'routing by shape-document type; purpose still requires proof'
    return CATEGORY_OWNER[record['category']], 'existing category; not proof of runtime use'


def code_import_graph():
    graph, issues = {}, []
    for path in sorted((ROOT / 'server').glob('myhero_*.py')):
        try:
            tree = ast.parse(path.read_text(encoding='utf-8-sig'))
        except SyntaxError as error:
            issues.append(dict(path=str(path.relative_to(ROOT)), error=str(error)))
            continue
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and 'myhero_' in node.module:
                imports.add(node.module.rsplit('.', 1)[-1])
            elif isinstance(node, ast.Import):
                imports.update(x.name.rsplit('.', 1)[-1] for x in node.names
                               if 'myhero_' in x.name)
        graph[path.stem] = sorted(imports)
    seen, pending = set(), ['myhero_gateway']
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        pending.extend(graph.get(name, []))
    notes = {
        'myhero_login_stub':'Alternative legacy/test entry point; do not wire it into the live gateway merely to increase coverage.',
        'myhero_room_list_codec':'Nonempty room-list codec has no direct gateway-import path in this snapshot; D2 must check and integrate the room flow.',
        'myhero_shop_notice_codec':'A conservative evidence codec; unproven failure notices must not be sent just to consume the module.',
    }
    return dict(graph=graph, parse_issues=issues,
        modules_without_gateway_import_path=[dict(module=name,
            interpretation=notes.get(name, 'New or alternate module; integration status requires review.'))
            for name in sorted(set(graph)-seen)],
        limits='AST import reachability is not a complete call graph, runtime trace or proof of dead code.')


def build():
    raw = AUDIT.read_bytes()
    audit = json.loads(raw)
    records = []
    for record in audit['records']:
        owner, basis = route(record)
        records.append(dict(record_id=record['record_id'], type=record['type'],
            names=record['names'], category=record['category'],
            existing_static_evidence_state=record['state'],
            static_consumer_count=record['consumer_count'], owner=owner,
            routing_basis=basis, record_level_runtime_use='not_measured'))
    ids = [x['record_id'] for x in records]
    if sorted(ids) != list(range(6426)) or len(set(ids)) != len(ids):
        raise ValueError('Every archive record must have exactly one routing owner')
    gap_owner = {gap: lane['id'] for lane in LANES for gap in lane['gap_ids']}
    gaps = [dict(item, assigned_lane=gap_owner.get(item['id'], 'ROOT'),
                 status='candidate_gap_needs_scope_review') for item in audit['gaps']]
    return dict(schema_version=1, kind='evidence_to_implementation_worklist',
        generated_at=datetime.now().astimezone().isoformat(),
        source_audit=str(AUDIT.relative_to(ROOT)), source_audit_sha256=hashlib.sha256(raw).hexdigest(),
        record_count=len(records), unresolved_purpose_count=audit['coverage']['unresolved_records'],
        owner_counts=dict(Counter(x['owner'] for x in records)),
        lanes=LANES, source_code_integration=code_import_graph(),
        native_code_scope='Feature/table/dispatcher evidence only; whole-DLL instruction execution coverage has not been measured.',
        review_cautions={
            'G-NAME-RESOLUTION':'Create-one-Entity pool misses are not proof of resource-load failure.',
            'G-SCRIPT-NOT-PARSED':'Missing Parsing-script log lines do not disprove a separate or on-demand loader.',
            'G-SCENEOBJ':'Five missing table-name literals do not establish dead tables or a mandatory server mapping.',
            'G-NPC-PLACEMENT':'Lobby has seven static NPCID properties; the unresolved original distribution concerns battle maps.',
            'G-WALLET-VISUAL':'User already accepted purchase, deduction and relog persistence; an old false state flag alone is not a new wallet defect.',
            'G-MATERIAL-COMPILE':'Compiler-message/block counts require per-material runtime verification before changes.',
        },
        acceptance_contract=[
            'Each delivery names exact source records/table rows/client-consumer addresses and missing server state.',
            'Known static protocol yields importable code and meaningful tests; unknown fields remain opaque.',
            'Coordinator owns shared gateway, live DB/client changes and final native verification.',
            'Do not declare a feature complete on file presence, imports or unit tests alone.',
            'Unresolved and developer/alternate content keep explicit status; no forced activation or deletion.',
        ],
        pending_launches_are_passive=True, concurrent_child_limit=3,
        gap_candidates=gaps, records=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('refusing to overwrite the existing routing snapshot')
    report = build()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as target:
        json.dump(report, target, ensure_ascii=True, indent=1)
        target.write('\n')
    print(json.dumps({k:report[k] for k in ('record_count','unresolved_purpose_count','owner_counts','concurrent_child_limit')}))


if __name__ == '__main__':
    main()
