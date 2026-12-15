"""Generated original ItemBase/EquipBase/ProfessionLevel correspondences.
Regenerate with tools/build_myhero_profession_weapons.py. No runtime file I/O.
"""
try:
    from server.myhero_loadout_codec import LoadoutPreset
    from server.myhero_world_pickup_codec import GroundWeaponTransitionSpec
except ModuleNotFoundError:
    from myhero_loadout_codec import LoadoutPreset
    from myhero_world_pickup_codec import GroundWeaponTransitionSpec

WEAPON_ROWS = {10: ('斧头', 'Wepon_futou_Z_01.jbo', 'Wepon_futou_Z_01.osm', 2, 1, '工人', 'Jbo_worker_01.jbo', (13, 15, 14)), 11: ('长刀', 'Wepon_changdao_Z_01.jbo', 'Wepon_changdao_Z_01.osm', 3, 1, '战士', '', (3, 4)), 12: ('单手弩', 'Wepon_gongnu_Z_01.jbo', 'Wepon_gongnu_Z_01.osm', 4, 1, '弓箭手', 'Jbo_shoot_01.jbo', (11, 12)), 13: ('火法杖', 'Wepon_fazhang_Z_01.jbo', 'Wepon_fazhang_Z_01.osm', 5, 1, '火法', 'Jbo_mage_01.jbo', (5, 7, 6)), 14: ('治疗权杖', 'Wepon_zhiliaozhang_Z_01.jbo', 'Wepon_zhiliaozhang_Z_01.osm', 6, 1, '牧师', 'Jbo_pastor_01.jbo', (8, 38, 10)), 15: ('小炸弹', 'Wepon_xiaozhadan_Z_01.jbo', 'Wepon_xiaozhadan_Z_01.osm', 2, 2, '投弹手', 'Jbo_work0_01.jbo', (28, 29)), 16: ('长枪', 'Wepon_changqiang_Z_01.jbo', 'Wepon_changqiang_Z_01.osm', 3, 2, '骑士', 'Jbo_guard0_01.jbo', (16, 17)), 17: ('火枪', 'Wepon_huoqiang_Z_01.jbo', 'Wepon_huoqiang_Z_01.osm', 4, 2, '火枪手', 'Jbo_shoot0_01.jbo', (26, 27)), 18: ('冰法杖', 'Wepon_bingfazhang_Z_01.jbo', 'Wepon_bingfazhang_Z_01.osm', 5, 2, '冰法', 'Jbo_mage0_01.jbo', (20, 22, 21)), 19: ('黑暗法仗', 'Wepon_heianzhang_Z_01.jbo', 'Wepon_heianzhang_Z_01.osm', 6, 2, '祭祀', 'Jbo_pastor0_01.jbo', (23, 39, 25))}

WEAPON_TRANSITIONS = {}
for item_id,(name,jbo,osm,pid,level,pname,pendant,skills) in WEAPON_ROWS.items():
    shield_id, shield_jbo = (20, "Wepon_dunpai_Z_01.jbo") if (pid, level) == (3, 1) else (0, "")
    preset=LoadoutPreset("profession_%s_%s"%(pid,level),pid,level,item_id,jbo,shield_id,shield_jbo,skills)
    WEAPON_TRANSITIONS[item_id]=GroundWeaponTransitionSpec(item_id,name,2,1,jbo,osm,item_id,129,pid,level,pname,pendant,preset)

NPC_TO_PROFESSION = {11000:(2,1),11001:(2,2),11002:(5,1),11003:(5,2),11004:(6,1),11005:(6,2),11006:(4,1),11007:(4,2),11008:(3,1),11009:(3,2)}
NPC_WEAPON_ITEMS = {npc:next(k for k,v in WEAPON_TRANSITIONS.items() if (v.profession_id,v.profession_level)==tier) for npc,tier in NPC_TO_PROFESSION.items()}
