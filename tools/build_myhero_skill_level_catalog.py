"""Generate a lossless, per-level runtime catalog from the pinned original table."""
import hashlib
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.recover_myhero_gather_protocol import _table,V3_DIR
from tools.probe_myhero_scene_assets import PairedArchive


def main():
    expected={'Resource.data':'9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e',
              'Data.index.txt':'18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6'}
    for name,sha in expected.items():
        assert hashlib.sha256((V3_DIR/name).read_bytes()).hexdigest()==sha,name
    archive=PairedArchive(V3_DIR/'Resource.data',V3_DIR/'Data.index.txt')
    try:
        rec,table=_table(archive,'SkillBase.tbl32')
        _,statuses=_table(archive,'StatusBase.tbl32')
    finally:
        archive.close()
    rows=table['rows']
    keys=[(r['ID'],r['baseLevel']) for r in rows]
    assert len(set(keys))==len(rows)==112
    text='"""Generated original SkillBase rows, keyed by (ID, baseLevel).\n\nRegenerate with tools/build_myhero_skill_level_catalog.py. No runtime file I/O.\n"""\n\n'
    text+='SOURCE_RESOURCE_SHA256 = '+repr(expected['Resource.data'])+'\n'
    text+='SOURCE_RECORD_ID = '+str(rec.record_id)+'\n'
    text+='SKILL_LEVEL_ROWS = {\n'
    text+=''.join('    '+repr(key)+': '+repr(row)+',\n' for key,row in zip(keys,rows))
    text+='}\n'
    text+='\nSTATUS_BASE_ROWS = {\n'
    text+=''.join('    '+repr(r['ID'])+': '+repr(r)+',\n' for r in statuses['rows'])
    text+='}\n'
    out=ROOT/'server/myhero_skill_levels.py'
    out.write_text(text,encoding='utf-8')
    print('Wrote',out,'rows',len(rows),'unique_ids',len({r['ID'] for r in rows}))


if __name__=='__main__':main()
