"""Export the ten original profession weapons for session-local factories."""
from pathlib import Path
import hashlib
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tools.recover_myhero_gather_protocol import _table,V3_DIR
from tools.probe_myhero_scene_assets import PairedArchive
from server.myhero_profession_skill_codec import PROFESSION_CATALOG


def main():
    for name,expected in (
        ('Resource.data','9e7216bfabbbe6cfa0e254deaeb289ea9f3cba1210c667bbe3f2ac3dd734f67e'),
        ('Data.index.txt','18762447a04b6cf73e007736d3d559cbab705231346e99fefbbafbebdbe787d6')):
        with (V3_DIR/name).open('rb') as source:
            assert hashlib.file_digest(source,'sha256').hexdigest()==expected,name
    ar=PairedArchive(V3_DIR/'Resource.data',V3_DIR/'Data.index.txt')
    try:
        _,it=_table(ar,'ItemBase.tbl32');_,eq=_table(ar,'EquipBase.tbl32')
    finally:ar.close()
    items={r['id']:r for r in it['rows']};equips={r['ID']:r for r in eq['rows']}
    rows={}
    for item_id in range(10,20):
        i,e=items[item_id],equips[item_id]
        assert i['Type']==2 and i['subType']==1 and e['equipPos']==129
        p=PROFESSION_CATALOG[(e['professionID'],e['professionLevel'])]
        assert p.right_weapon_item_id==item_id
        rows[item_id]=(i['name'],i['objfile'],i['osmfile'],p.profession_id,p.profession_level,
                       p.name,p.pendant_jbo,p.unique_skill_ids)
    text='"""Generated original ItemBase/EquipBase/ProfessionLevel correspondences.\nRegenerate with tools/build_myhero_profession_weapons.py. No runtime file I/O.\n"""\n'
    text+='try:\n    from server.myhero_loadout_codec import LoadoutPreset\n    from server.myhero_world_pickup_codec import GroundWeaponTransitionSpec\nexcept ModuleNotFoundError:\n    from myhero_loadout_codec import LoadoutPreset\n    from myhero_world_pickup_codec import GroundWeaponTransitionSpec\n\n'
    text+='WEAPON_ROWS = '+repr(rows)+'\n\n'
    text+='WEAPON_TRANSITIONS = {}\nfor item_id,(name,jbo,osm,pid,level,pname,pendant,skills) in WEAPON_ROWS.items():\n    preset=LoadoutPreset("profession_%s_%s"%(pid,level),pid,level,item_id,jbo,0,"",skills)\n    WEAPON_TRANSITIONS[item_id]=GroundWeaponTransitionSpec(item_id,name,2,1,jbo,osm,item_id,129,pid,level,pname,pendant,preset)\n'
    text+='\nNPC_TO_PROFESSION = {11000:(2,1),11001:(2,2),11002:(5,1),11003:(5,2),11004:(6,1),11005:(6,2),11006:(4,1),11007:(4,2),11008:(3,1),11009:(3,2)}\n'
    text+='NPC_WEAPON_ITEMS = {npc:next(k for k,v in WEAPON_TRANSITIONS.items() if (v.profession_id,v.profession_level)==tier) for npc,tier in NPC_TO_PROFESSION.items()}\n'
    (ROOT/'server/myhero_profession_weapons.py').write_text(text,encoding='utf-8')
    print('WEAPONS_EXPORTED',len(rows))


if __name__=='__main__':main()
